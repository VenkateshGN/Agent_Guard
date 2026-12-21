"""Unit tests for the AgentGuard administrator provisioning CLI."""

from __future__ import annotations

import io
import logging
from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.cli import (
    CLIError,
    create_agent_with_key,
    issue_api_key,
    main,
    parse_uuid_arg,
    revoke_api_key,
    validate_agent_name,
    validate_environment,
    validate_expires_days,
    validate_key_name,
)
from app.core.enums import AgentEnvironment, AgentStatus, APIKeyHashAlgorithm
from app.core.security import verify_api_key_hash
from app.db.models import Agent, AgentAPIKey
from app.modules.audit.repository import AuditRepository

TEST_PEPPER = "cli-unit-test-pepper-minimum-32-characters-long"


def test_validate_agent_and_key_names() -> None:
    """Valid names pass with trimming; empty, malformed, or overly long names fail."""
    assert validate_agent_name("  research-agent_v1.0  ") == "research-agent_v1.0"
    assert validate_key_name("  production-key  ") == "production-key"

    for bad in ("", "   ", "-leading-dash", "has space", "bad/name", "a" * 121):
        with pytest.raises(CLIError):
            validate_agent_name(bad)

    for bad_key in ("", "   ", "bad\nkey", "k" * 121):
        with pytest.raises(CLIError):
            validate_key_name(bad_key)


def test_validate_environment_uses_existing_enum() -> None:
    """Environment validator strictly accepts existing AgentEnvironment enum values."""
    assert validate_environment("development") is AgentEnvironment.DEVELOPMENT
    assert validate_environment("staging") is AgentEnvironment.STAGING
    assert validate_environment("production") is AgentEnvironment.PRODUCTION

    for bad in ("", "dev", "prod", "local"):
        with pytest.raises(CLIError, match="Allowed values"):
            validate_environment(bad)


def test_parse_uuid_and_expires_days() -> None:
    """UUID and expires-days validators reject invalid inputs safely."""
    sample = uuid4()
    assert parse_uuid_arg(str(sample), label="agent-id") == sample
    with pytest.raises(CLIError, match="expected a valid UUID"):
        parse_uuid_arg("not-a-uuid", label="agent-id")

    assert validate_expires_days(None) is None
    assert validate_expires_days(30) == 30
    for bad in (0, -5, 3651):
        with pytest.raises(CLIError):
            validate_expires_days(bad)


def test_create_agent_persists_hash_not_plaintext_and_logs_no_secrets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Provisioning stores only prefix + HMAC hash, commits once, and logs no sensitive values."""
    caplog.set_level(logging.DEBUG)
    session = MagicMock()
    session.execute.return_value.scalar_one_or_none.return_value = None
    audit_repo = MagicMock(spec=AuditRepository)

    result = create_agent_with_key(
        session,
        name="unit-cli-agent",
        environment="development",
        pepper=TEST_PEPPER,
        key_name="initial",
        expires_days=30,
        audit_repo=audit_repo,
    )

    assert len(result.api_key.key_prefix) == 16
    assert result.api_key.key_hash != result.raw_key
    assert result.api_key.hash_algorithm == APIKeyHashAlgorithm.HMAC_SHA256.value
    assert verify_api_key_hash(result.raw_key, result.api_key.key_hash, pepper=TEST_PEPPER)
    assert result.raw_key not in repr(result)
    assert session.commit.call_count == 1
    assert audit_repo.append.call_count == 2

    # Logs and audit metadata must never contain raw key, prefix, hash, or pepper.
    for sensitive in (
        result.raw_key,
        result.api_key.key_prefix,
        result.api_key.key_hash,
        TEST_PEPPER,
    ):
        assert sensitive not in caplog.text
        for call in audit_repo.append.call_args_list:
            assert sensitive not in str(call.kwargs.get("event_data", {}))


def test_create_agent_rejects_duplicate_name_and_rolls_back_on_error() -> None:
    """Duplicate names fail cleanly; DB errors roll back without committing."""
    session = MagicMock()
    session.execute.return_value.scalar_one_or_none.return_value = uuid4()
    with pytest.raises(CLIError, match="already exists"):
        create_agent_with_key(
            session,
            name="dup-agent",
            environment="staging",
            pepper=TEST_PEPPER,
        )
    session.commit.assert_not_called()

    session_err = MagicMock()
    session_err.execute.return_value.scalar_one_or_none.return_value = None
    session_err.flush.side_effect = SQLAlchemyError("SELECT secret FROM db")
    with pytest.raises(CLIError, match="database error") as exc_info:
        create_agent_with_key(
            session_err,
            name="err-agent",
            environment="production",
            pepper=TEST_PEPPER,
        )
    assert "SELECT secret" not in str(exc_info.value)
    session_err.rollback.assert_called_once()
    session_err.commit.assert_not_called()


def test_issue_key_rejects_missing_or_inactive_agent() -> None:
    """Issuing keys fails for missing, SUSPENDED, or REVOKED agents."""
    session = MagicMock()
    session.get.return_value = None
    with pytest.raises(CLIError, match="Agent not found"):
        issue_api_key(session, agent_id=uuid4(), key_name="k1", pepper=TEST_PEPPER)

    for bad_status in (AgentStatus.SUSPENDED.value, AgentStatus.REVOKED.value):
        session.get.return_value = Agent(
            id=uuid4(),
            name="inactive",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=bad_status,
        )
        with pytest.raises(CLIError, match=bad_status):
            issue_api_key(session, agent_id=uuid4(), key_name="k1", pepper=TEST_PEPPER)
    session.commit.assert_not_called()


def test_revoke_key_rejects_missing_or_already_revoked() -> None:
    """Revoking fails safely when key is missing or already revoked."""
    session = MagicMock()
    session.get.return_value = None
    with pytest.raises(CLIError, match="API key not found"):
        revoke_api_key(session, key_id=uuid4())

    session.get.return_value = AgentAPIKey(
        id=uuid4(),
        agent_id=uuid4(),
        name="already-rev",
        key_prefix="ag_dev_123456789",
        key_hash="a" * 64,
        created_at=datetime.now(UTC),
        revoked_at=datetime.now(UTC),
    )
    with pytest.raises(CLIError, match="already revoked"):
        revoke_api_key(session, key_id=uuid4())
    session.commit.assert_not_called()


def test_cli_main_returns_nonzero_and_safe_error_messages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CLI main() emits clean errors without tracebacks on invalid args or unexpected failures."""
    out, err = io.StringIO(), io.StringIO()
    code = main(
        ["issue-key", "--agent-id", "not-a-uuid", "--key-name", "k1"], stdout=out, stderr=err
    )
    assert code == 1
    assert "Invalid agent-id" in err.getvalue()
    assert "Traceback" not in err.getvalue()

    def boom():
        raise RuntimeError("secret-db-password-leak")

    monkeypatch.setattr("app.cli.get_session_factory", boom)
    out2, err2 = io.StringIO(), io.StringIO()
    code2 = main(
        ["revoke-key", "--key-id", str(uuid4())],
        stdout=out2,
        stderr=err2,
    )
    assert code2 == 1
    assert "secret-db-password-leak" not in err2.getvalue()
    assert "Traceback" not in err2.getvalue()
