"""Offline unit tests for Step 1C Action, Execution, Recovery & Audit ORM models."""

from uuid import uuid4

from sqlalchemy import CheckConstraint, DateTime, UniqueConstraint, Uuid, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.schema import CreateIndex, CreateTable

from app.core.enums import (
    ActionState,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.db.base import Base
from app.db.models import (
    ActionRequest,
    Approval,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)

STEP_1C_MODELS = (
    ActionRequest,
    RiskAssessment,
    Approval,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    AuditEvent,
)


def _unique_constraint_columns(table_name: str) -> set[tuple[str, ...]]:
    table = Base.metadata.tables[table_name]
    return {
        tuple(col.name for col in constraint.columns)
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }


def _check_constraint_names(table_name: str) -> set[str]:
    table = Base.metadata.tables[table_name]
    return {
        constraint.name
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint) and constraint.name is not None
    }


def _compile_pg_ddl(table_name: str) -> str:
    table = Base.metadata.tables[table_name]
    dialect = postgresql.dialect()
    parts = [str(CreateTable(table).compile(dialect=dialect))]
    for index in sorted(table.indexes, key=lambda idx: idx.name or ""):
        parts.append(str(CreateIndex(index).compile(dialect=dialect)))
    return "\n".join(parts)


def test_step_1c_models_use_uuid_pks_and_utc_timestamps() -> None:
    """All seven Step 1C models use UUID PKs and timezone-aware UTC timestamps."""
    expected_ts_cols = {
        "action_requests": {"created_at", "updated_at"},
        "risk_assessments": {"created_at"},
        "approvals": {"requested_at", "decided_at", "expires_at", "created_at", "updated_at"},
        "executions": {"started_at", "completed_at", "verified_at", "created_at", "updated_at"},
        "execution_attempts": {"started_at", "completed_at", "created_at"},
        "recovery_decisions": {"created_at", "updated_at"},
        "audit_events": {"created_at"},
    }
    for model in STEP_1C_MODELS:
        pk_cols = list(model.__table__.primary_key.columns)
        assert len(pk_cols) == 1
        assert pk_cols[0].name == "id"
        assert isinstance(pk_cols[0].type, Uuid)
        assert pk_cols[0].type.as_uuid is True

        for col_name in expected_ts_cols[model.__tablename__]:
            col = model.__table__.c[col_name]
            assert isinstance(col.type, DateTime)
            assert col.type.timezone is True

    # Append-only / historical tables intentionally omit updated_at.
    assert "updated_at" not in AuditEvent.__table__.c
    assert "updated_at" not in RiskAssessment.__table__.c
    assert "updated_at" not in ExecutionAttempt.__table__.c


def test_model_construction_and_defaults() -> None:
    """Constructing Step 1C models populates expected enum defaults cleanly."""
    action = ActionRequest(
        agent_id=uuid4(),
        action_type="payment.refund",
        name="Refund order",
        idempotency_key="idem-1",
        correlation_id="corr-1",
    )
    approval = Approval(action_id=uuid4())
    execution = Execution(action_id=uuid4(), idempotency_key="idem-1")
    attempt = ExecutionAttempt(execution_id=uuid4(), attempt_number=1)
    recovery = RecoveryDecision(
        execution_id=uuid4(),
        recovery_action=RecoveryAction.RECONCILE.value,
        reason="Timeout received; verify external status before retry.",
    )
    audit = AuditEvent(
        event_type="action.received",
        actor_type=AuditActorType.AGENT.value,
        description="Action submitted",
        correlation_id="corr-1",
    )

    assert action.__table__.c["status"].default.arg == ActionState.RECEIVED.value
    assert approval.__table__.c["status"].default.arg == ApprovalStatus.PENDING.value
    assert execution.__table__.c["status"].default.arg == ExecutionState.CREATED.value
    assert attempt.__table__.c["status"].default.arg == ExecutionAttemptStatus.STARTED.value
    assert recovery.__table__.c["status"].default.arg == RecoveryDecisionStatus.PENDING.value
    assert audit.event_type == "action.received"


def test_jsonb_columns_use_callable_dict_factories() -> None:
    """All JSONB columns across Step 1C use callable dict factories returning distinct dicts."""
    jsonb_columns = [
        ("action_requests", "requested_payload"),
        ("action_requests", "context"),
        ("action_requests", "policy_snapshot"),
        ("risk_assessments", "factors"),
        ("executions", "result"),
        ("executions", "error"),
        ("execution_attempts", "request_metadata"),
        ("execution_attempts", "response_metadata"),
        ("recovery_decisions", "details"),
        ("audit_events", "event_data"),
    ]
    for table_name, col_name in jsonb_columns:
        col = Base.metadata.tables[table_name].c[col_name]
        assert isinstance(col.type, JSONB), f"{table_name}.{col_name} must be JSONB"
        assert col.default is not None and col.default.is_callable
        first, second = col.default.arg(None), col.default.arg(None)
        assert first == {} and second == {} and first is not second
        assert col.server_default is not None


def test_foreign_keys_and_delete_behaviors() -> None:
    """FK delete rules preserve history via RESTRICT and keep audit/optional refs via SET NULL."""
    assert {fk.target_fullname: fk.ondelete for fk in ActionRequest.__table__.foreign_keys} == {
        "agents.id": "RESTRICT"
    }
    assert {fk.target_fullname: fk.ondelete for fk in RiskAssessment.__table__.foreign_keys} == {
        "action_requests.id": "RESTRICT"
    }
    assert {fk.target_fullname: fk.ondelete for fk in Approval.__table__.foreign_keys} == {
        "action_requests.id": "RESTRICT"
    }
    assert {fk.target_fullname: fk.ondelete for fk in Execution.__table__.foreign_keys} == {
        "action_requests.id": "RESTRICT"
    }
    assert {fk.target_fullname: fk.ondelete for fk in ExecutionAttempt.__table__.foreign_keys} == {
        "executions.id": "RESTRICT"
    }
    assert {fk.target_fullname: fk.ondelete for fk in RecoveryDecision.__table__.foreign_keys} == {
        "executions.id": "RESTRICT",
        "execution_attempts.execution_id": "RESTRICT",
        "execution_attempts.id": "RESTRICT",
    }
    composite_fks = [
        fk
        for fk in RecoveryDecision.__table__.foreign_key_constraints
        if fk.name == "fk_recovery_decisions_execution_attempt_same_exec"
    ]
    assert len(composite_fks) == 1
    assert [col.name for col in composite_fks[0].columns] == [
        "execution_id",
        "execution_attempt_id",
    ]
    assert [elem.target_fullname for elem in composite_fks[0].elements] == [
        "execution_attempts.execution_id",
        "execution_attempts.id",
    ]
    assert composite_fks[0].ondelete == "RESTRICT"
    assert RecoveryDecision.__table__.c["execution_attempt_id"].nullable is True
    assert {fk.target_fullname: fk.ondelete for fk in AuditEvent.__table__.foreign_keys} == {
        "action_requests.id": "SET NULL",
        "executions.id": "SET NULL",
        "agents.id": "SET NULL",
    }


def test_unique_constraints_and_partial_pending_approval_index() -> None:
    """Idempotency, 1:1 execution, attempt numbering, and single pending approval are enforced."""
    assert ("agent_id", "idempotency_key") in _unique_constraint_columns("action_requests")
    assert ("action_id",) in _unique_constraint_columns("executions")
    assert ("idempotency_key",) in _unique_constraint_columns("executions")
    assert ("execution_id", "attempt_number") in _unique_constraint_columns("execution_attempts")
    assert ("execution_id", "id") in _unique_constraint_columns("execution_attempts")

    approval_indexes = {idx.name: idx for idx in Approval.__table__.indexes}
    pending_idx = approval_indexes["uq_approvals_one_pending_per_action"]
    assert pending_idx.unique is True
    assert str(pending_idx.dialect_options["postgresql"]["where"]) == "status = 'PENDING'"


def test_check_constraints_cover_states_scores_and_timestamps() -> None:
    """All Step 1C CHECK constraints match lifecycle enums and domain invariants."""
    assert {
        "ck_action_requests_status_valid",
        "ck_action_requests_idempotency_key_non_empty",
    }.issubset(_check_constraint_names("action_requests"))
    assert {
        "ck_risk_assessments_risk_score_range",
        "ck_risk_assessments_risk_level_valid",
        "ck_risk_assessments_policy_version_positive",
    }.issubset(_check_constraint_names("risk_assessments"))
    assert {
        "ck_approvals_status_valid",
        "ck_approvals_decided_after_requested",
        "ck_approvals_expires_after_requested",
    }.issubset(_check_constraint_names("approvals"))
    assert {
        "ck_executions_status_valid",
        "ck_executions_idempotency_key_non_empty",
        "ck_executions_completed_after_started",
        "ck_executions_verified_after_started",
    }.issubset(_check_constraint_names("executions"))
    assert {
        "ck_execution_attempts_status_valid",
        "ck_execution_attempts_attempt_number_positive",
        "ck_execution_attempts_completed_after_started",
    }.issubset(_check_constraint_names("execution_attempts"))
    assert {
        "ck_recovery_decisions_recovery_action_valid",
        "ck_recovery_decisions_status_valid",
    }.issubset(_check_constraint_names("recovery_decisions"))
    assert {"ck_audit_events_actor_type_valid"}.issubset(_check_constraint_names("audit_events"))


def test_relationships_are_properly_wired() -> None:
    """ORM relationships link actions, assessments, approvals, executions, attempts, and audits."""
    action_rels = inspect(ActionRequest).relationships
    exec_rels = inspect(Execution).relationships
    attempt_rels = inspect(ExecutionAttempt).relationships
    recovery_rels = inspect(RecoveryDecision).relationships
    audit_rels = inspect(AuditEvent).relationships

    assert action_rels["agent"].target.name == "agents"
    assert action_rels["execution"].uselist is False
    assert action_rels["execution"].back_populates == "action"
    assert action_rels["risk_assessments"].back_populates == "action"
    assert action_rels["approvals"].back_populates == "action"
    assert action_rels["audit_events"].back_populates == "action"

    assert exec_rels["attempts"].back_populates == "execution"
    assert exec_rels["recovery_decisions"].back_populates == "execution"
    assert exec_rels["audit_events"].back_populates == "execution"

    assert attempt_rels["recovery_decisions"].back_populates == "execution_attempt"
    assert recovery_rels["execution_attempt"].back_populates == "recovery_decisions"
    assert audit_rels["agent"].target.name == "agents"


def test_postgresql_ddl_compiles_for_all_step_1c_tables() -> None:
    """All seven Step 1C tables and indexes compile cleanly to PostgreSQL DDL."""
    for model in STEP_1C_MODELS:
        ddl = _compile_pg_ddl(model.__tablename__)
        assert f"CREATE TABLE {model.__tablename__}" in ddl

    approvals_ddl = _compile_pg_ddl("approvals")
    assert "WHERE status = 'PENDING'" in approvals_ddl
    risk_ddl = _compile_pg_ddl("risk_assessments")
    assert "risk_score >= 0 AND risk_score <= 100" in risk_ddl
    exec_ddl = _compile_pg_ddl("executions")
    assert "'UNKNOWN'" in exec_ddl and "'FAILED'" in exec_ddl
