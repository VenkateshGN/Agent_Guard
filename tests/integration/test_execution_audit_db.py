"""PostgreSQL integration tests for Step 1C Action, Execution, Recovery & Audit models."""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.enums import (
    ActionState,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.db.models import (
    ActionRequest,
    Agent,
    Approval,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine

pytestmark = pytest.mark.integration


@pytest.fixture
def pg_session() -> Generator[Session, None, None]:
    """Yield a transactional PostgreSQL session against the Alembic-migrated schema."""
    engine = get_engine()
    try:
        connection = engine.connect()
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for integration tests: {exc.__class__.__name__}")

    outer_tx = connection.begin()
    try:
        session = Session(bind=connection, join_transaction_mode="create_savepoint")
        try:
            yield session
        finally:
            session.close()
    finally:
        outer_tx.rollback()
        connection.close()


def _create_action(pg_session: Session, idempotency_key: str = "idem-action-1") -> ActionRequest:
    agent = Agent(name=f"agent-{idempotency_key}")
    pg_session.add(agent)
    pg_session.flush()

    action = ActionRequest(
        agent_id=agent.id,
        action_type="payment.refund",
        name="Process customer refund",
        description="Refund order #1001",
        requested_payload={"order_id": "1001", "amount": 250.0, "currency": "USD"},
        context={"channel": "support"},
        idempotency_key=idempotency_key,
        status=ActionState.RECEIVED.value,
        policy_snapshot={"refund-limit": {"version": 1, "effect": "REQUIRE_APPROVAL"}},
        correlation_id="corr-step-1c",
    )
    pg_session.add(action)
    pg_session.flush()
    return action


def test_full_action_lifecycle_records_round_trip(pg_session: Session) -> None:
    """Create an ActionRequest with assessments, approval, execution, attempts, recovery, audit."""
    now = datetime.now(UTC)
    action = _create_action(pg_session, idempotency_key="idem-full-flow")

    assessment_1 = RiskAssessment(
        action_id=action.id,
        risk_score=65,
        risk_level=RiskLevel.HIGH.value,
        reason="Refund exceeds auto-approval threshold",
        factors={"amount_score": 45, "frequency_score": 20},
        evaluated_policy_version=1,
    )
    assessment_2 = RiskAssessment(
        action_id=action.id,
        risk_score=55,
        risk_level=RiskLevel.MEDIUM.value,
        reason="Reassessed after customer verification",
        factors={"amount_score": 45, "verified_customer_discount": -10},
        evaluated_policy_version=1,
    )
    approval = Approval(
        action_id=action.id,
        status=ApprovalStatus.APPROVED.value,
        requested_at=now,
        decided_at=now + timedelta(minutes=2),
        expires_at=now + timedelta(hours=1),
        approver_id="reviewer-1",
        reason="Verified refund eligibility",
    )
    execution = Execution(
        action_id=action.id,
        status=ExecutionState.UNKNOWN.value,
        idempotency_key="idem-exec-full-flow",
        external_reference="psp-ref-1001",
        started_at=now + timedelta(minutes=3),
    )
    pg_session.add_all([assessment_1, assessment_2, approval, execution])
    pg_session.flush()

    attempt_1 = ExecutionAttempt(
        execution_id=execution.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.TIMEOUT.value,
        started_at=now + timedelta(minutes=3),
        completed_at=now + timedelta(minutes=3, seconds=10),
        request_metadata={"method": "POST", "endpoint": "/refunds"},
        response_metadata={},
        error_type="ReadTimeout",
        error_message="Timed out waiting for payment gateway",
        external_reference="psp-ref-1001",
    )
    attempt_2 = ExecutionAttempt(
        execution_id=execution.id,
        attempt_number=2,
        status=ExecutionAttemptStatus.SUCCEEDED.value,
        started_at=now + timedelta(minutes=4),
        completed_at=now + timedelta(minutes=4, seconds=1),
        request_metadata={"method": "GET", "endpoint": "/refunds/psp-ref-1001"},
        response_metadata={"http_status": 200, "remote_state": "settled"},
        external_reference="psp-ref-1001",
    )
    pg_session.add_all([attempt_1, attempt_2])
    pg_session.flush()

    recovery_1 = RecoveryDecision(
        execution_id=execution.id,
        execution_attempt_id=attempt_1.id,
        recovery_action=RecoveryAction.RECONCILE.value,
        reason="Timeout does not confirm failure; reconcile external transaction first.",
        details={"allow_blind_retry": False},
        status=RecoveryDecisionStatus.EXECUTED.value,
    )
    recovery_2 = RecoveryDecision(
        execution_id=execution.id,
        execution_attempt_id=None,
        recovery_action=RecoveryAction.WAIT.value,
        reason="Execution-level backoff before final verification.",
        status=RecoveryDecisionStatus.PENDING.value,
    )
    audit = AuditEvent(
        action_id=action.id,
        execution_id=execution.id,
        agent_id=action.agent_id,
        event_type="execution.outcome_unknown",
        actor_type=AuditActorType.RECOVERY_ENGINE.value,
        actor_id="reconciler-v1",
        description="Gateway timed out; scheduled reconciliation.",
        event_data={"external_reference": "psp-ref-1001"},
        correlation_id=action.correlation_id,
    )
    pg_session.add_all([recovery_1, recovery_2, audit])
    pg_session.flush()

    assert len(action.risk_assessments) == 2
    assert action.approvals[0].status == ApprovalStatus.APPROVED.value
    assert action.execution is not None
    assert action.execution.status == ExecutionState.UNKNOWN.value
    assert [a.attempt_number for a in action.execution.attempts] == [1, 2]
    assert len(action.execution.recovery_decisions) == 2
    assert action.audit_events[0].created_at.tzinfo is not None


def test_duplicate_action_idempotency_key_rejected(pg_session: Session) -> None:
    """Duplicate (agent_id, idempotency_key) submissions are rejected by PostgreSQL."""
    first = _create_action(pg_session, idempotency_key="idem-dup")

    duplicate = ActionRequest(
        agent_id=first.agent_id,
        action_type="payment.refund",
        name="Duplicate refund",
        idempotency_key="idem-dup",
        correlation_id="corr-dup-2",
    )
    pg_session.add(duplicate)
    with pytest.raises(IntegrityError):
        pg_session.flush()
    pg_session.rollback()


@pytest.mark.parametrize("bad_score", [-1, 101])
def test_risk_score_bounds_enforced(pg_session: Session, bad_score: int) -> None:
    """CHECK constraint rejects risk_score values outside 0..100."""
    action = _create_action(pg_session, idempotency_key=f"idem-risk-{bad_score}")
    pg_session.add(
        RiskAssessment(
            action_id=action.id,
            risk_score=bad_score,
            risk_level=RiskLevel.CRITICAL.value,
            reason="Out-of-bounds test",
        )
    )
    with pytest.raises(IntegrityError):
        pg_session.flush()
    pg_session.rollback()


def test_partial_unique_index_prevents_duplicate_pending_approval(pg_session: Session) -> None:
    """Only one PENDING approval is allowed per action, while prior history is preserved."""
    now = datetime.now(UTC)
    action = _create_action(pg_session, idempotency_key="idem-approval-uniq")

    expired = Approval(
        action_id=action.id,
        status=ApprovalStatus.EXPIRED.value,
        requested_at=now - timedelta(hours=2),
        expires_at=now - timedelta(hours=1),
    )
    pending_1 = Approval(
        action_id=action.id,
        status=ApprovalStatus.PENDING.value,
        requested_at=now,
    )
    pg_session.add_all([expired, pending_1])
    pg_session.flush()

    pending_2 = Approval(
        action_id=action.id,
        status=ApprovalStatus.PENDING.value,
        requested_at=now + timedelta(seconds=5),
    )
    pg_session.add(pending_2)
    with pytest.raises(IntegrityError):
        pg_session.flush()
    pg_session.rollback()


def test_one_execution_per_action_and_unique_attempt_number(pg_session: Session) -> None:
    """PostgreSQL enforces 1:1 executions and unique (execution_id, attempt_number)."""
    action = _create_action(pg_session, idempotency_key="idem-exec-uniq")
    exec_1 = Execution(action_id=action.id, idempotency_key="idem-exec-1")
    pg_session.add(exec_1)
    pg_session.flush()

    with pytest.raises(IntegrityError), pg_session.begin_nested():
        pg_session.add(Execution(action_id=action.id, idempotency_key="idem-exec-2"))
        pg_session.flush()

    attempt_1 = ExecutionAttempt(execution_id=exec_1.id, attempt_number=1)
    pg_session.add(attempt_1)
    pg_session.flush()

    with pytest.raises(IntegrityError), pg_session.begin_nested():
        pg_session.add(ExecutionAttempt(execution_id=exec_1.id, attempt_number=1))
        pg_session.flush()


def test_audit_event_persists_with_nullable_references(pg_session: Session) -> None:
    """AuditEvent allows system-level events without action, execution, or agent FKs."""
    event = AuditEvent(
        event_type="system.health_check",
        actor_type=AuditActorType.SYSTEM.value,
        description="System startup verified",
        event_data={"version": "0.1.0"},
        correlation_id="corr-sys-1",
    )
    pg_session.add(event)
    pg_session.flush()

    assert event.id is not None
    assert event.action_id is None
    assert event.execution_id is None
    assert event.agent_id is None
    assert event.created_at.tzinfo is not None


def test_recovery_decision_execution_consistency_constraints(pg_session: Session) -> None:
    """Composite FK guarantees recovery decisions only reference attempts from their execution."""
    action_a = _create_action(pg_session, idempotency_key="idem-rec-a")
    action_b = _create_action(pg_session, idempotency_key="idem-rec-b")

    exec_a = Execution(action_id=action_a.id, idempotency_key="ag_exec_rec_a")
    exec_b = Execution(action_id=action_b.id, idempotency_key="ag_exec_rec_b")
    pg_session.add_all([exec_a, exec_b])
    pg_session.flush()

    attempt_a = ExecutionAttempt(
        execution_id=exec_a.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.TIMEOUT.value,
    )
    attempt_b = ExecutionAttempt(
        execution_id=exec_b.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.FAILED.value,
    )
    pg_session.add_all([attempt_a, attempt_b])
    pg_session.flush()

    # 1. Valid: references an attempt belonging to its own execution.
    valid_decision = RecoveryDecision(
        execution_id=exec_a.id,
        execution_attempt_id=attempt_a.id,
        recovery_action=RecoveryAction.RECONCILE.value,
        reason="Attempt timed out; verify remote state first.",
        status=RecoveryDecisionStatus.EXECUTED.value,
    )
    pg_session.add(valid_decision)
    pg_session.flush()
    assert valid_decision.id is not None

    # 2. Valid: execution-level recovery decision with execution_attempt_id = NULL.
    exec_level_decision = RecoveryDecision(
        execution_id=exec_a.id,
        execution_attempt_id=None,
        recovery_action=RecoveryAction.WAIT.value,
        reason="Execution-level backoff before reconciliation.",
        status=RecoveryDecisionStatus.EXECUTED.value,
    )
    pg_session.add(exec_level_decision)
    pg_session.flush()
    assert exec_level_decision.execution_attempt_id is None

    # 3. Invalid: references an attempt belonging to a DIFFERENT execution (must be rejected).
    with (
        pytest.raises(IntegrityError, match="fk_recovery_decisions_execution_attempt_same_exec"),
        pg_session.begin_nested(),
    ):
        pg_session.add(
            RecoveryDecision(
                execution_id=exec_a.id,
                execution_attempt_id=attempt_b.id,
                recovery_action=RecoveryAction.ESCALATE.value,
                reason="Invalid cross-execution attempt reference.",
            )
        )
        pg_session.flush()

    # 4. Invalid: deleting an execution attempt referenced by a recovery decision (RESTRICT).
    with pytest.raises(IntegrityError), pg_session.begin_nested():
        pg_session.delete(attempt_a)
        pg_session.flush()
