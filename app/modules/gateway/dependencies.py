"""FastAPI dependencies for Bearer API key authentication and correlation ID resolution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import NoReturn
from uuid import uuid4

from fastapi import Depends, Request
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import AgentStatus
from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    InternalServerError,
    RequestValidationError,
)
from app.core.logging import get_logger
from app.core.rate_limit.dependencies import check_auth_failure_limit
from app.core.rate_limit.policies import RateLimitScope
from app.core.security import (
    parse_api_key_prefix,
    perform_dummy_key_check,
    verify_api_key_hash,
)
from app.db.base import utc_now
from app.db.models.agent import Agent
from app.db.models.agent_api_key import AgentAPIKey
from app.db.session import get_db
from app.modules.gateway.repository import GatewayRepository
from app.modules.gateway.schemas import validate_correlation_id

logger = get_logger(__name__)

_gateway_repo = GatewayRepository()


@dataclass(frozen=True, slots=True)
class AuthenticatedAgent:
    """Verified agent identity and matching API key record for the current request."""

    agent: Agent
    api_key: AgentAPIKey


def _extract_bearer_token(authorization_headers: list[str]) -> str:
    """Parse a single strict RFC 6750 Authorization: Bearer <token> header without logging it."""
    if len(authorization_headers) != 1:
        raise AuthenticationError()
    authorization = authorization_headers[0]
    if not authorization or any(ch in authorization for ch in ("\t", "\r", "\n")):
        raise AuthenticationError()
    # Require exactly one ASCII space separating "Bearer" and the token (no extra whitespace).
    parts = authorization.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise AuthenticationError()
    token = parts[1]
    if not token:
        raise AuthenticationError()
    return token


def get_correlation_id(request: Request) -> str:
    """Return the validated correlation ID attached to request.state, or generate one."""
    existing = getattr(request.state, "correlation_id", None)
    if isinstance(existing, str) and existing:
        return existing
    generated = f"corr_{uuid4()}"
    request.state.correlation_id = generated
    return generated


def resolve_correlation_id(request: Request) -> str:
    """Validate optional X-Correlation-ID header for gateway endpoints."""
    header_values = request.headers.getlist("x-correlation-id")
    if not header_values:
        return get_correlation_id(request)
    if len(header_values) > 1:
        raise RequestValidationError(
            "Multiple X-Correlation-ID headers are not allowed.",
            code="VALIDATION_ERROR",
        )
    try:
        validated = validate_correlation_id(header_values[0])
    except ValueError as exc:
        # Never echo back an invalid header value; keep the safe generated request ID.
        raise RequestValidationError(str(exc), code="VALIDATION_ERROR") from exc
    request.state.correlation_id = validated
    return validated


def _fail_agent_auth(request: Request) -> NoReturn:
    check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_AGENT, request=request)
    raise AuthenticationError()


def get_authenticated_agent(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthenticatedAgent:
    """Authenticate an AI agent via Bearer API key using candidate-prefix HMAC verification.

    Invariants:
    - ``key_prefix`` is ONLY a database lookup hint, never proof of identity.
    - All candidate rows sharing ``key_prefix`` are checked with ``hmac.compare_digest()``.
    - If more than one candidate verifies (collision/ambiguity), authentication is rejected.
    - All invalid credential states return the exact same generic 401 message.
    """
    try:
        raw_key = _extract_bearer_token(request.headers.getlist("authorization"))
    except AuthenticationError:
        _fail_agent_auth(request)
    key_prefix = parse_api_key_prefix(raw_key)
    if key_prefix is None:
        _fail_agent_auth(request)

    pepper = get_settings().api_key_pepper.get_secret_value()
    candidates = _gateway_repo.find_api_keys_by_prefix(db, key_prefix)
    if not candidates:
        perform_dummy_key_check(raw_key, pepper)
        _fail_agent_auth(request)

    # Evaluate every candidate (no early break) to detect ambiguous prefix collisions safely.
    matched: list[AgentAPIKey] = []
    for candidate in candidates:
        if verify_api_key_hash(
            raw_key=raw_key,
            stored_hash=candidate.key_hash,
            pepper=pepper,
            algorithm=candidate.hash_algorithm,
        ):
            matched.append(candidate)

    if len(matched) == 0:
        _fail_agent_auth(request)

    if len(matched) > 1:
        logger.warning(
            "Ambiguous API key collision detected",
            extra={
                "candidate_count": len(matched),
                "correlation_id": get_correlation_id(request),
            },
        )
        _fail_agent_auth(request)

    api_key = matched[0]
    now = utc_now()
    if not api_key.is_active(at=now):
        _fail_agent_auth(request)

    agent = api_key.agent
    if agent.status != AgentStatus.ACTIVE.value:
        logger.info(
            "Rejected request from inactive agent",
            extra={
                "agent_id": str(agent.id),
                "correlation_id": get_correlation_id(request),
            },
        )
        raise AuthorizationError("Agent is not active.")

    try:
        _gateway_repo.touch_api_key_last_used(db, api_key, now)
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.warning(
            "Failed updating API key last_used_at: %s",
            exc.__class__.__name__,
            extra={
                "agent_id": str(agent.id),
                "correlation_id": get_correlation_id(request),
            },
        )
        raise InternalServerError() from exc

    return AuthenticatedAgent(agent=agent, api_key=api_key)
