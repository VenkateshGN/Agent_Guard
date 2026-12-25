"""Unit tests for SQLAlchemy base metadata, mixins, enums, and session helpers."""

from datetime import UTC
from unittest.mock import MagicMock

import pytest
from sqlalchemy.exc import OperationalError

from app.core.enums import ActionState, ExecutionState, RecoveryAction
from app.db import models, session
from app.db.base import (
    NAMING_CONVENTION,
    Base,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    enum_check_constraint,
    utc_now,
)


def test_naming_convention_and_model_registry_are_initialized() -> None:
    """Base metadata uses deterministic naming conventions and exports all 12 core models."""
    assert Base.metadata.naming_convention == NAMING_CONVENTION
    assert set(models.__all__) == {
        "ActionRequest",
        "Agent",
        "AgentAPIKey",
        "AgentPermission",
        "Approval",
        "AuditEvent",
        "BackgroundJob",
        "Execution",
        "ExecutionAttempt",
        "Policy",
        "RecoveryDecision",
        "RiskAssessment",
    }
    assert set(Base.metadata.tables) == {
        "agents",
        "agent_api_keys",
        "policies",
        "agent_permissions",
        "action_requests",
        "risk_assessments",
        "approvals",
        "executions",
        "execution_attempts",
        "recovery_decisions",
        "audit_events",
        "background_jobs",
    }


def test_utc_now_is_timezone_aware_utc() -> None:
    """utc_now returns a timezone-aware UTC datetime."""
    now = utc_now()
    assert now.tzinfo is UTC
    assert now.utcoffset() == UTC.utcoffset(now)


def test_mixins_declare_expected_columns() -> None:
    """UUID and timestamp mixins expose expected SQLAlchemy 2.0 mapped attributes."""
    assert hasattr(UUIDPrimaryKeyMixin, "id")
    assert hasattr(TimestampMixin, "created_at")
    assert hasattr(TimestampMixin, "updated_at")


def test_finalized_lifecycle_enums_match_spec() -> None:
    """Action, Execution, and Recovery enums match the finalized AgentGuard specification."""
    assert {state.value for state in ActionState} == {
        "RECEIVED",
        "VALIDATING",
        "REJECTED",
        "AWAITING_APPROVAL",
        "APPROVED",
        "EXECUTING",
        "COMPLETED",
        "FAILED",
        "ESCALATED",
    }
    assert {state.value for state in ExecutionState} == {
        "CREATED",
        "EXECUTING",
        "SUCCEEDED",
        "FAILED",
        "UNKNOWN",
        "RECONCILING",
        "RECOVERY_PENDING",
        "ESCALATED",
    }
    assert {action.value for action in RecoveryAction} == {
        "RETRY",
        "RECONCILE",
        "COMPENSATE",
        "WAIT",
        "ESCALATE",
        "NO_ACTION",
    }


def test_enum_check_constraint_builds_valid_expression() -> None:
    """enum_check_constraint renders an explicit IN (...) SQL CHECK expression."""
    constraint = enum_check_constraint("state", RecoveryAction)
    assert constraint.name == "state_valid"
    assert str(constraint.sqltext) == (
        "state IN ('RETRY', 'RECONCILE', 'COMPENSATE', 'WAIT', 'ESCALATE', 'NO_ACTION')"
    )


def test_check_database_connection_returns_true_on_select_1(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """check_database_connection returns True when SELECT 1 executes cleanly."""
    mock_conn = MagicMock()
    mock_engine = MagicMock()
    mock_engine.connect.return_value.__enter__.return_value = mock_conn
    monkeypatch.setattr(session, "get_engine", lambda: mock_engine)

    assert session.check_database_connection() is True
    mock_conn.execute.assert_called_once()


def test_check_database_connection_returns_false_on_sqlalchemy_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """check_database_connection catches SQLAlchemy errors and reports False."""
    mock_engine = MagicMock()
    mock_engine.connect.side_effect = OperationalError("SELECT 1", {}, Exception("down"))
    monkeypatch.setattr(session, "get_engine", lambda: mock_engine)

    assert session.check_database_connection() is False


def test_get_db_rolls_back_and_closes_on_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_db rolls back the session on unhandled exceptions and always closes it."""
    mock_db = MagicMock()
    monkeypatch.setattr(session, "get_session_factory", lambda: lambda: mock_db)

    gen = session.get_db()
    yielded = next(gen)
    assert yielded is mock_db

    with pytest.raises(RuntimeError, match="boom"):
        gen.throw(RuntimeError("boom"))

    mock_db.rollback.assert_called_once()
    mock_db.close.assert_called_once()
