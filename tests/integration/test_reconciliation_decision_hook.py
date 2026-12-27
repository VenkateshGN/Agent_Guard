"""Live PostgreSQL 16 tests for Step 5E reconciliation-completion hook on RETRY decisions."""

from __future__ import annotations

import threading
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.exceptions import ConflictError, InternalServerError
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    MockExecutionAdapter,
    ReconciliationOutcome,
)
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.recovery import RecoveryDecisionService

pytestmark = pytest.mark.integration

_REV = AuthenticatedReviewer(reviewer_id="hook-reviewer")


def _settings(*, max_recon_attempts: int = 3, backoff: float = 1.0) -> Settings:
    base = get_settings()
    return Settings(
        _env_file=None,
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr("rev_hook_test_key_0123456789abcdef_XYZ"),
        reconciliation_max_attempts=max_recon_attempts,
        reconciliation_backoff_seconds=backoff,
        recovery_retry_backoff_seconds=1.0,
    )


def _caps() -> AdapterCapabilities:
    return AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
    )


def _seed_retry_unknown(
    session: Session,
    agent_ids: list[UUID],
    *,
    attempt_status: ExecutionAttemptStatus = ExecutionAttemptStatus.TIMEOUT,
    link_latest_attempt: bool = True,
    linked_decision_id_override: UUID | None = None,
) -> tuple[Execution, RecoveryDecision]:
    now = utc_now()
    agent = Agent(
        name=f"hook-{uuid4().hex[:10]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)

    action = ActionRequest(
        agent_id=agent.id,
        action_type="inventory.update",
        name="Hook test",
        requested_payload={"order_id": "ord_h"},
        context={},
        idempotency_key=f"caller-{uuid4().hex}",
        status=ActionState.EXECUTING.value,
        policy_snapshot={
            "snapshot_version": 1,
            "final_effect": PolicyEffect.ALLOW.value,
            "reason_code": "MATCHED_ALLOW_POLICY",
            "winning_policy_id": str(uuid4()),
            "winning_policy_version": 1,
            "effective_max_risk_score_for_auto_approve": 49,
            "evaluated_policy_count": 1,
            "policies": [{"policy_id": "p1", "reason_code": "MATCHED"}],
        },
        correlation_id=f"corr-{uuid4().hex[:12]}",
    )
    session.add(action)
    session.flush()
    session.add(
        RiskAssessment(
            action_id=action.id,
            risk_score=10,
            risk_level=RiskLevel.LOW.value,
            reason="low",
            factors={},
        )
    )
    execution = Execution(
        action_id=action.id,
        status=ExecutionState.UNKNOWN.value,
        idempotency_key=f"ag_exec_{uuid4().hex}",
        started_at=now - timedelta(seconds=30),
        completed_at=None,
    )
    session.add(execution)
    session.flush()

    attempt_1 = ExecutionAttempt(
        execution_id=execution.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.FAILED.value,
        started_at=now - timedelta(seconds=30),
        completed_at=now - timedelta(seconds=25),
        error_type="VALIDATION_ERROR",
    )
    session.add(attempt_1)
    session.flush()

    decision = RecoveryDecision(
        id=uuid4(),
        execution_id=execution.id,
        execution_attempt_id=attempt_1.id,
        recovery_action=RecoveryAction.RETRY.value,
        reason="hook test retry",
        details={
            "snapshot_version": 1,
            "diagnosis_category": "VALIDATION_FAILURE",
            "diagnosis_certainty": "CONFIRMED_NO_SIDE_EFFECT",
            "max_total_attempts": 3,
            "earliest_retry_at": (now - timedelta(seconds=5)).isoformat(),
            "required_adapter_capabilities": ["supports_retry_after_failed"],
            "verified_adapter_capabilities": ["supports_retry_after_failed"],
            "eligibility_reason_codes": ["RETRY_ELIGIBLE_CONFIRMED_FAILED"],
        },
        status=RecoveryDecisionStatus.APPROVED.value,
        decided_by="recovery-engine",
        decided_at=now - timedelta(seconds=20),
        created_at=now - timedelta(seconds=20),
        updated_at=now - timedelta(seconds=20),
    )
    session.add(decision)
    session.flush()

    metadata = {}
    if link_latest_attempt:
        metadata["recovery_decision_id"] = str(linked_decision_id_override or decision.id)

    attempt_2 = ExecutionAttempt(
        execution_id=execution.id,
        attempt_number=2,
        status=attempt_status.value,
        started_at=now - timedelta(seconds=15),
        completed_at=now - timedelta(seconds=10),
        error_type="TimeoutError",
        request_metadata=metadata,
    )
    session.add(attempt_2)
    session.commit()
    return execution, decision


def _cleanup(agent_ids: list[UUID]) -> None:
    if not agent_ids:
        return
    with get_session_factory()() as session:
        action_ids = list(
            session.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
            .scalars()
            .all()
        )
        session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
        if action_ids:
            exec_ids = list(
                session.execute(select(Execution.id).where(Execution.action_id.in_(action_ids)))
                .scalars()
                .all()
            )
            if exec_ids:
                session.execute(
                    delete(RecoveryDecision).where(RecoveryDecision.execution_id.in_(exec_ids))
                )
                session.execute(
                    delete(ExecutionAttempt).where(ExecutionAttempt.execution_id.in_(exec_ids))
                )
                session.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
            session.execute(delete(RiskAssessment).where(RiskAssessment.action_id.in_(action_ids)))
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


@pytest.fixture
def pg_agents() -> Generator[list[UUID], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")
    agent_ids: list[UUID] = []
    try:
        yield agent_ids
    finally:
        _cleanup(agent_ids)


def _reconciler(
    outcome: ReconciliationOutcome,
    *,
    max_attempts: int = 3,
    audit_repo: AuditRepository | None = None,
    resolver=None,
) -> ReconciliationService:
    adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update"}),
        capabilities=_caps(),
        reconcile_resolver=resolver or (lambda _k, _r: outcome),
    )
    return ReconciliationService(
        adapter_registry=AdapterRegistry(adapters=(adapter,)),
        audit_repo=audit_repo,
        settings=_settings(max_recon_attempts=max_attempts),
    )


def test_reconcile_succeeded_and_failed_close_linked_retry_decision(
    pg_agents: list[UUID],
) -> None:
    """Tests 1, 2, 6: SUCCEEDED and FAILED mark APPROVED RETRY EXECUTED; repeat blocked."""
    for outcome, expected_exec, expected_code in (
        (ReconciliationOutcome.SUCCEEDED, ExecutionState.SUCCEEDED, "RECONCILE_SUCCEEDED"),
        (ReconciliationOutcome.FAILED, ExecutionState.FAILED, "RECONCILE_FAILED"),
    ):
        with get_session_factory()() as s:
            execution, decision = _seed_retry_unknown(s, pg_agents)
            exec_id, dec_id = execution.id, decision.id
            orig_details = deepcopy(decision.details)

        svc = _reconciler(outcome)
        with get_session_factory()() as s:
            res = svc.reconcile_execution(s, execution_id=exec_id)
            assert res.outcome is outcome
            assert res.execution_status is expected_exec

        with get_session_factory()() as s:
            row = s.get(RecoveryDecision, dec_id)
            assert row.status == RecoveryDecisionStatus.EXECUTED.value
            assert row.details == orig_details
            exec_events = [
                ev
                for ev in s.execute(
                    select(AuditEvent).where(
                        AuditEvent.execution_id == exec_id,
                        AuditEvent.event_type == "recovery.decision_executed",
                    )
                )
                .scalars()
                .all()
            ]
            assert len(exec_events) == 1
            assert exec_events[0].event_data["reason_codes"] == [expected_code]
            assert "claim_token" not in exec_events[0].event_data

        # Repeated reconciliation call is rejected; zero duplicate decision transitions.
        with get_session_factory()() as s, pytest.raises(ConflictError):
            svc.reconcile_execution(s, execution_id=exec_id)
        with get_session_factory()() as s:
            count = len(
                s.execute(
                    select(AuditEvent).where(
                        AuditEvent.execution_id == exec_id,
                        AuditEvent.event_type == "recovery.decision_executed",
                    )
                )
                .scalars()
                .all()
            )
            assert count == 1


def test_reconcile_absent_cancels_indeterminate_keeps_approved_and_escalated_cancels(
    pg_agents: list[UUID],
) -> None:
    """Tests 3, 4, 5: ABSENT & ESCALATED cancel decision; INDETERMINATE retains APPROVED."""
    # Authoritative ABSENT cancels linked APPROVED RETRY decision with RECONCILE_ABSENT (H-02).
    with get_session_factory()() as s:
        ex_abs, dec_abs = _seed_retry_unknown(
            s, pg_agents, attempt_status=ExecutionAttemptStatus.UNKNOWN
        )
        ex_abs_id, dec_abs_id = ex_abs.id, dec_abs.id
    with get_session_factory()() as s:
        res_abs = _reconciler(ReconciliationOutcome.ABSENT).reconcile_execution(
            s, execution_id=ex_abs_id
        )
        assert res_abs.execution_status is ExecutionState.UNKNOWN
    with get_session_factory()() as s:
        abs_row = s.get(RecoveryDecision, dec_abs_id)
        assert abs_row is not None
        assert abs_row.status == RecoveryDecisionStatus.CANCELLED.value
        assert abs_row.decided_by == "reconciliation-service"
        abs_cancels = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == ex_abs_id,
                    AuditEvent.event_type == "recovery.decision_cancelled",
                )
            )
            .scalars()
            .all()
        )
        assert len(abs_cancels) == 1
        assert abs_cancels[0].event_data["previous_status"] == RecoveryDecisionStatus.APPROVED.value
        assert abs_cancels[0].event_data["new_status"] == RecoveryDecisionStatus.CANCELLED.value
        assert abs_cancels[0].event_data["reason_codes"] == ["RECONCILE_ABSENT"]

    # INDETERMINATE below max attempts retains APPROVED (must not cancel).
    with get_session_factory()() as s:
        ex_ind, dec_ind = _seed_retry_unknown(s, pg_agents)
        ex_ind_id, dec_ind_id = ex_ind.id, dec_ind.id
    with get_session_factory()() as s:
        res_ind = _reconciler(
            ReconciliationOutcome.INDETERMINATE, max_attempts=3
        ).reconcile_execution(s, execution_id=ex_ind_id)
        assert res_ind.execution_status is ExecutionState.UNKNOWN
    with get_session_factory()() as s:
        assert s.get(RecoveryDecision, dec_ind_id).status == RecoveryDecisionStatus.APPROVED.value
        ind_cancels = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == ex_ind_id,
                    AuditEvent.event_type == "recovery.decision_cancelled",
                )
            )
            .scalars()
            .all()
        )
        assert ind_cancels == []

    # ESCALATED (max_attempts=1) cancels linked APPROVED RETRY decision with audit.
    with get_session_factory()() as s:
        ex_esc, dec_esc = _seed_retry_unknown(s, pg_agents)
        ex_esc_id, dec_esc_id = ex_esc.id, dec_esc.id
    with get_session_factory()() as s:
        res_esc = _reconciler(
            ReconciliationOutcome.INDETERMINATE, max_attempts=1
        ).reconcile_execution(s, execution_id=ex_esc_id)
        assert res_esc.execution_status is ExecutionState.ESCALATED
    with get_session_factory()() as s:
        row = s.get(RecoveryDecision, dec_esc_id)
        assert row.status == RecoveryDecisionStatus.CANCELLED.value
        assert row.decided_by == "reconciliation-service"
        cancels = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == ex_esc_id,
                    AuditEvent.event_type == "recovery.decision_cancelled",
                )
            )
            .scalars()
            .all()
        )
        assert len(cancels) == 1
        assert cancels[0].event_data["reason_codes"] == ["MAX_RECONCILIATION_ATTEMPTS_EXCEEDED"]


def test_unrelated_attempt_and_rollback_and_concurrent_cancel(
    pg_agents: list[UUID],
) -> None:
    """Tests 7, 8, 9: unrelated attempt isolated; DB error rolls back; cancel race blocked."""
    # 7. Unrelated attempt (no recovery_decision_id) leaves APPROVED decision untouched.
    with get_session_factory()() as s:
        ex_unrel, dec_unrel = _seed_retry_unknown(s, pg_agents, link_latest_attempt=False)
        ex_unrel_id, dec_unrel_id = ex_unrel.id, dec_unrel.id
    with get_session_factory()() as s:
        _reconciler(ReconciliationOutcome.SUCCEEDED).reconcile_execution(
            s, execution_id=ex_unrel_id
        )
    with get_session_factory()() as s:
        assert s.get(RecoveryDecision, dec_unrel_id).status == RecoveryDecisionStatus.APPROVED.value

    # 8. DB failure on recovery.decision_executed audit rolls back execution & decision together.
    with get_session_factory()() as s:
        ex_rb, dec_rb = _seed_retry_unknown(s, pg_agents)
        ex_rb_id, dec_rb_id = ex_rb.id, dec_rb.id

    real_audit = AuditRepository()
    failing_audit = MagicMock(wraps=real_audit)

    def _fail_on_dec_exec(sess, **kwargs):
        if kwargs.get("event_type") == "recovery.decision_executed":
            raise OperationalError("stmt", {}, Exception("simulated audit failure"))
        return real_audit.append(sess, **kwargs)

    failing_audit.append.side_effect = _fail_on_dec_exec
    with get_session_factory()() as s, pytest.raises(InternalServerError):
        _reconciler(ReconciliationOutcome.SUCCEEDED, audit_repo=failing_audit).reconcile_execution(
            s, execution_id=ex_rb_id
        )
    with get_session_factory()() as s:
        assert s.get(RecoveryDecision, dec_rb_id).status == RecoveryDecisionStatus.APPROVED.value
        assert s.get(Execution, ex_rb_id).status == ExecutionState.RECONCILING.value

    # 9. Concurrent reconciliation completion vs cancel_decision() remains race-free.
    entered = threading.Event()
    release = threading.Event()

    def _blocking(_key, _ref):
        entered.set()
        assert release.wait(timeout=5.0)
        return ReconciliationOutcome.SUCCEEDED

    with get_session_factory()() as s:
        ex_conc, dec_conc = _seed_retry_unknown(s, pg_agents)
        ex_conc_id, dec_conc_id = ex_conc.id, dec_conc.id

    recon_svc = _reconciler(ReconciliationOutcome.SUCCEEDED, resolver=_blocking)
    rec_dec_svc = RecoveryDecisionService(settings=_settings())

    def _run_recon():
        with get_session_factory()() as sr:
            return recon_svc.reconcile_execution(sr, execution_id=ex_conc_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_run_recon)
        assert entered.wait(timeout=5.0)

        with get_session_factory()() as sc, pytest.raises(ConflictError) as exc_info:
            rec_dec_svc.cancel_decision(sc, reviewer=_REV, decision_id=dec_conc_id)
        assert exc_info.value.code == "RECOVERY_OPERATION_ALREADY_STARTED"

        release.set()
        res = future.result(timeout=5.0)

    assert res.execution_status is ExecutionState.SUCCEEDED
    with get_session_factory()() as s:
        assert s.get(RecoveryDecision, dec_conc_id).status == RecoveryDecisionStatus.EXECUTED.value
