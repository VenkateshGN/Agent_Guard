"""Administrator CLI for provisioning AgentGuard agents and managing API keys.

Usage:
    uv run python -m app.cli --help
    uv run python -m app.cli create-agent --name billing-agent --environment development
    uv run python -m app.cli issue-key --agent-id <UUID> --key-name rotation-key
    uv run python -m app.cli revoke-key --key-id <UUID>

Security invariants:
- Reuses ``app.core.security.generate_api_key`` (CSPRNG + peppered HMAC-SHA256).
- Plaintext API keys are NEVER stored, logged, or passed as CLI arguments.
- Plaintext API keys are printed ONCE to stdout ONLY AFTER the DB transaction commits.
- Administrative audit events contain safe IDs/metadata only (never keys, prefixes, or hashes).
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TextIO
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import (
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    AuditActorType,
)
from app.core.logging import get_logger
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import Agent, AgentAPIKey
from app.db.session import get_session_factory
from app.modules.audit.repository import AuditRepository

logger = get_logger(__name__)

_AGENT_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
_CLI_ACTOR_ID = "agentguard-cli"
_MAX_NAME_LENGTH = 120
_MAX_EXPIRES_DAYS = 3650


class CLIError(Exception):
    """Safe, user-facing CLI error with no secrets, SQL, or stack traces."""


@dataclass(frozen=True, slots=True)
class ProvisionedAgentResult:
    """Result returned only after Agent, initial API key, and audit events are committed."""

    agent: Agent
    api_key: AgentAPIKey
    raw_key: str = field(repr=False)

    def __repr__(self) -> str:
        return (
            f"ProvisionedAgentResult(agent_id={self.agent.id!s}, "
            f"api_key_id={self.api_key.id!s}, raw_key='[REDACTED]')"
        )


@dataclass(frozen=True, slots=True)
class IssuedKeyResult:
    """Result returned only after a new API key and audit event are committed."""

    agent: Agent
    api_key: AgentAPIKey
    raw_key: str = field(repr=False)

    def __repr__(self) -> str:
        return (
            f"IssuedKeyResult(agent_id={self.agent.id!s}, "
            f"api_key_id={self.api_key.id!s}, raw_key='[REDACTED]')"
        )


def validate_agent_name(value: str) -> str:
    """Validate an agent name (1-120 chars, alphanumeric start, ._ - allowed)."""
    cleaned = value.strip()
    if not (1 <= len(cleaned) <= _MAX_NAME_LENGTH) or not _AGENT_NAME_PATTERN.fullmatch(cleaned):
        raise CLIError(
            "Agent name must be 1-120 characters starting with a letter or digit "
            "(allowed: letters, digits, '.', '_', '-')."
        )
    return cleaned


def validate_key_name(value: str) -> str:
    """Validate a human-friendly API key label (1-120 chars, no control characters)."""
    cleaned = value.strip()
    if not (1 <= len(cleaned) <= _MAX_NAME_LENGTH):
        raise CLIError("Key name must be between 1 and 120 characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise CLIError("Key name must not contain control characters.")
    return cleaned


def validate_environment(value: str) -> AgentEnvironment:
    """Validate environment against the existing AgentEnvironment enum."""
    cleaned = value.strip()
    try:
        return AgentEnvironment(cleaned)
    except ValueError as exc:
        allowed = ", ".join(env.value for env in AgentEnvironment)
        raise CLIError(f"Invalid environment. Allowed values: {allowed}.") from exc


def parse_uuid_arg(value: str, *, label: str) -> UUID:
    """Parse a UUID CLI argument or raise a safe CLIError."""
    try:
        return UUID(value.strip())
    except (ValueError, AttributeError) as exc:
        raise CLIError(f"Invalid {label}: expected a valid UUID.") from exc


def validate_expires_days(value: int | None) -> int | None:
    """Validate optional API key expiration in days."""
    if value is None:
        return None
    if value < 1 or value > _MAX_EXPIRES_DAYS:
        raise CLIError(f"expires-days must be between 1 and {_MAX_EXPIRES_DAYS}.")
    return value


def _compute_expires_at(now: datetime, expires_days: int | None) -> datetime | None:
    if expires_days is None:
        return None
    return now + timedelta(days=expires_days)


def _format_utc(timestamp: datetime | None) -> str:
    if timestamp is None:
        return "none"
    return timestamp.astimezone().isoformat() if timestamp.tzinfo is None else timestamp.isoformat()


def create_agent_with_key(
    session: Session,
    *,
    name: str,
    environment: AgentEnvironment | str,
    pepper: str,
    key_name: str = "initial-key",
    description: str | None = None,
    expires_days: int | None = None,
    algorithm: APIKeyHashAlgorithm = APIKeyHashAlgorithm.HMAC_SHA256,
    audit_repo: AuditRepository | None = None,
) -> ProvisionedAgentResult:
    """Create an ACTIVE Agent, its initial hashed API key, and audit events atomically."""
    validated_name = validate_agent_name(name)
    validated_env = (
        environment
        if isinstance(environment, AgentEnvironment)
        else validate_environment(environment)
    )
    validated_key_name = validate_key_name(key_name)
    validated_days = validate_expires_days(expires_days)
    cleaned_description = description.strip() if description is not None else None
    audit = audit_repo or AuditRepository()

    existing = session.execute(
        select(Agent.id).where(Agent.name == validated_name)
    ).scalar_one_or_none()
    if existing is not None:
        raise CLIError(f"An agent named '{validated_name}' already exists.")

    now = utc_now()
    generated = generate_api_key(environment=validated_env, pepper=pepper, algorithm=algorithm)
    expires_at = _compute_expires_at(now, validated_days)
    correlation_id = f"cli_{uuid4()}"

    agent = Agent(
        name=validated_name,
        description=cleaned_description,
        environment=validated_env.value,
        status=AgentStatus.ACTIVE.value,
    )
    api_key = AgentAPIKey(
        agent=agent,
        name=validated_key_name,
        key_prefix=generated.key_prefix,
        key_hash=generated.key_hash,
        hash_algorithm=generated.hash_algorithm,
        created_at=now,
        expires_at=expires_at,
    )

    try:
        session.add(agent)
        session.add(api_key)
        session.flush()
        audit.append(
            session,
            event_type="agent.created",
            actor_type=AuditActorType.SYSTEM,
            actor_id=_CLI_ACTOR_ID,
            agent_id=agent.id,
            description=f"Agent '{agent.name}' provisioned via CLI.",
            event_data={
                "operation": "create-agent",
                "agent_name": agent.name,
                "environment": agent.environment,
                "status": agent.status,
            },
            correlation_id=correlation_id,
        )
        audit.append(
            session,
            event_type="api_key.issued",
            actor_type=AuditActorType.SYSTEM,
            actor_id=_CLI_ACTOR_ID,
            agent_id=agent.id,
            description=f"Initial API key issued for agent '{agent.name}' via CLI.",
            event_data={
                "operation": "create-agent",
                "api_key_id": str(api_key.id),
                "key_name": api_key.name,
                "hash_algorithm": api_key.hash_algorithm,
                "expires_at": expires_at.isoformat() if expires_at is not None else None,
            },
            correlation_id=correlation_id,
        )
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        orig = exc.orig
        diag = getattr(orig, "diag", None)
        if getattr(diag, "constraint_name", None) == "uq_agents_name":
            raise CLIError(f"An agent named '{validated_name}' already exists.") from exc
        logger.error("Integrity error provisioning agent", extra={"correlation_id": correlation_id})
        raise CLIError("Failed to provision agent due to a database constraint.") from exc
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "Database error provisioning agent: %s",
            exc.__class__.__name__,
            extra={"correlation_id": correlation_id},
        )
        raise CLIError("Failed to provision agent due to a database error.") from exc

    logger.info(
        "Agent provisioned via CLI",
        extra={
            "agent_id": str(agent.id),
            "api_key_id": str(api_key.id),
            "environment": agent.environment,
            "correlation_id": correlation_id,
        },
    )
    return ProvisionedAgentResult(agent=agent, api_key=api_key, raw_key=generated.raw_key)


def issue_api_key(
    session: Session,
    *,
    agent_id: UUID,
    key_name: str,
    pepper: str,
    expires_days: int | None = None,
    algorithm: APIKeyHashAlgorithm = APIKeyHashAlgorithm.HMAC_SHA256,
    audit_repo: AuditRepository | None = None,
) -> IssuedKeyResult:
    """Issue a new hashed API key for an existing ACTIVE agent and commit atomically."""
    validated_key_name = validate_key_name(key_name)
    validated_days = validate_expires_days(expires_days)
    audit = audit_repo or AuditRepository()

    agent = session.get(Agent, agent_id)
    if agent is None:
        raise CLIError("Agent not found.")
    if agent.status != AgentStatus.ACTIVE.value:
        raise CLIError(f"Cannot issue API key for agent with status '{agent.status}'.")

    now = utc_now()
    generated = generate_api_key(
        environment=AgentEnvironment(agent.environment),
        pepper=pepper,
        algorithm=algorithm,
    )
    expires_at = _compute_expires_at(now, validated_days)
    correlation_id = f"cli_{uuid4()}"

    api_key = AgentAPIKey(
        agent_id=agent.id,
        name=validated_key_name,
        key_prefix=generated.key_prefix,
        key_hash=generated.key_hash,
        hash_algorithm=generated.hash_algorithm,
        created_at=now,
        expires_at=expires_at,
    )

    try:
        session.add(api_key)
        session.flush()
        audit.append(
            session,
            event_type="api_key.issued",
            actor_type=AuditActorType.SYSTEM,
            actor_id=_CLI_ACTOR_ID,
            agent_id=agent.id,
            description=f"API key issued for agent '{agent.name}' via CLI.",
            event_data={
                "operation": "issue-key",
                "api_key_id": str(api_key.id),
                "key_name": api_key.name,
                "environment": agent.environment,
                "hash_algorithm": api_key.hash_algorithm,
                "expires_at": expires_at.isoformat() if expires_at is not None else None,
            },
            correlation_id=correlation_id,
        )
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "Database error issuing API key: %s",
            exc.__class__.__name__,
            extra={"agent_id": str(agent.id), "correlation_id": correlation_id},
        )
        raise CLIError("Failed to issue API key due to a database error.") from exc

    logger.info(
        "API key issued via CLI",
        extra={
            "agent_id": str(agent.id),
            "api_key_id": str(api_key.id),
            "correlation_id": correlation_id,
        },
    )
    return IssuedKeyResult(agent=agent, api_key=api_key, raw_key=generated.raw_key)


def revoke_api_key(
    session: Session,
    *,
    key_id: UUID,
    audit_repo: AuditRepository | None = None,
) -> AgentAPIKey:
    """Revoke an existing API key by setting revoked_at to the current UTC timestamp."""
    audit = audit_repo or AuditRepository()
    api_key = session.get(AgentAPIKey, key_id)
    if api_key is None:
        raise CLIError("API key not found.")
    if api_key.is_revoked:
        raise CLIError("API key is already revoked.")

    now = utc_now()
    # Respect ck_agent_api_keys_revoked_after_created even if clocks are tightly spaced.
    if api_key.created_at is not None and now < api_key.created_at:
        now = api_key.created_at
    api_key.revoked_at = now
    correlation_id = f"cli_{uuid4()}"

    try:
        session.add(api_key)
        session.flush()
        audit.append(
            session,
            event_type="api_key.revoked",
            actor_type=AuditActorType.SYSTEM,
            actor_id=_CLI_ACTOR_ID,
            agent_id=api_key.agent_id,
            description="API key revoked via CLI.",
            event_data={
                "operation": "revoke-key",
                "api_key_id": str(api_key.id),
                "key_name": api_key.name,
                "revoked_at": now.isoformat(),
            },
            correlation_id=correlation_id,
        )
        session.commit()
    except SQLAlchemyError as exc:
        session.rollback()
        logger.error(
            "Database error revoking API key: %s",
            exc.__class__.__name__,
            extra={"api_key_id": str(key_id), "correlation_id": correlation_id},
        )
        raise CLIError("Failed to revoke API key due to a database error.") from exc

    logger.info(
        "API key revoked via CLI",
        extra={
            "agent_id": str(api_key.agent_id),
            "api_key_id": str(api_key.id),
            "correlation_id": correlation_id,
        },
    )
    return api_key


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for the AgentGuard administrator CLI."""
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="AgentGuard administrator CLI for provisioning agents and API keys.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    env_choices = [env.value for env in AgentEnvironment]

    create_parser = subparsers.add_parser(
        "create-agent",
        help="Create a new ACTIVE agent and issue its initial API key.",
    )
    create_parser.add_argument("--name", required=True, help="Unique agent name.")
    create_parser.add_argument(
        "--environment",
        required=True,
        choices=env_choices,
        help="Deployment environment for the agent.",
    )
    create_parser.add_argument(
        "--key-name",
        default="initial-key",
        help="Friendly label for the initial API key (default: initial-key).",
    )
    create_parser.add_argument(
        "--description",
        default=None,
        help="Optional description of the agent.",
    )
    create_parser.add_argument(
        "--expires-days",
        type=int,
        default=None,
        help="Optional API key expiration in days (1-3650).",
    )

    issue_parser = subparsers.add_parser(
        "issue-key",
        help="Issue a new API key for an existing ACTIVE agent.",
    )
    issue_parser.add_argument("--agent-id", required=True, help="Target agent UUID.")
    issue_parser.add_argument("--key-name", required=True, help="Friendly label for the API key.")
    issue_parser.add_argument(
        "--expires-days",
        type=int,
        default=None,
        help="Optional API key expiration in days (1-3650).",
    )

    revoke_parser = subparsers.add_parser(
        "revoke-key",
        help="Revoke an existing API key immediately.",
    )
    revoke_parser.add_argument("--key-id", required=True, help="API key UUID to revoke.")

    return parser


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Run the administrator CLI and return a POSIX exit code."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        settings = get_settings()
        pepper = settings.api_key_pepper.get_secret_value()
        with get_session_factory()() as session:
            if args.command == "create-agent":
                result = create_agent_with_key(
                    session,
                    name=args.name,
                    environment=args.environment,
                    pepper=pepper,
                    key_name=args.key_name,
                    description=args.description,
                    expires_days=args.expires_days,
                )
                print("Agent provisioned successfully.", file=out)
                print(f"  Agent ID:    {result.agent.id}", file=out)
                print(f"  Agent Name:  {result.agent.name}", file=out)
                print(f"  Environment: {result.agent.environment}", file=out)
                print(f"  Status:      {result.agent.status}", file=out)
                print(f"  Key ID:      {result.api_key.id}", file=out)
                print(f"  Key Name:    {result.api_key.name}", file=out)
                print(f"  Created At:  {_format_utc(result.api_key.created_at)}", file=out)
                print(f"  Expires At:  {_format_utc(result.api_key.expires_at)}", file=out)
                print(f"  API Key:     {result.raw_key}", file=out)
                print(
                    "WARNING: Copy and store this API key securely now. "
                    "AgentGuard cannot display or recover it again.",
                    file=out,
                )
                return 0

            if args.command == "issue-key":
                agent_id = parse_uuid_arg(args.agent_id, label="agent-id")
                issued = issue_api_key(
                    session,
                    agent_id=agent_id,
                    key_name=args.key_name,
                    pepper=pepper,
                    expires_days=args.expires_days,
                )
                print("API key issued successfully.", file=out)
                print(f"  Agent ID:   {issued.agent.id}", file=out)
                print(f"  Key ID:     {issued.api_key.id}", file=out)
                print(f"  Key Name:   {issued.api_key.name}", file=out)
                print(f"  Created At: {_format_utc(issued.api_key.created_at)}", file=out)
                print(f"  Expires At: {_format_utc(issued.api_key.expires_at)}", file=out)
                print(f"  API Key:    {issued.raw_key}", file=out)
                print(
                    "WARNING: Copy and store this API key securely now. "
                    "AgentGuard cannot display or recover it again.",
                    file=out,
                )
                return 0

            if args.command == "revoke-key":
                key_id = parse_uuid_arg(args.key_id, label="key-id")
                revoked = revoke_api_key(session, key_id=key_id)
                print("API key revoked successfully.", file=out)
                print(f"  Agent ID:   {revoked.agent_id}", file=out)
                print(f"  Key ID:     {revoked.id}", file=out)
                print(f"  Key Name:   {revoked.name}", file=out)
                print(f"  Revoked At: {_format_utc(revoked.revoked_at)}", file=out)
                return 0

        raise CLIError("Unsupported command.")
    except CLIError as exc:
        print(f"Error: {exc}", file=err)
        return 1
    except Exception:
        print("Error: An unexpected error occurred. Check configuration and logs.", file=err)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
