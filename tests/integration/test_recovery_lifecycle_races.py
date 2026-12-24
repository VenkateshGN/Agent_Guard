"""Live PostgreSQL 16 concurrency & cancellation-race regression tests (Step 5E audit)."""

from __future__ import annotations

import threading
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.exceptions import ConflictError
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
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    MockExecutionAdapter,
    ReconciliationOutcome,
)
from app.modules.recovery import RecoveryDecisionService

pytestmark = pytest.mark.integration

_REV_A = AuthenticatedReviewer(reviewer_id="reviewer-a")
_REV_B = AuthenticatedReviewer(reviewer_id="reviewer-b")


def _settings(*, backoff: float = 1.0) -> Settings:
    base = get_settings()
    return Settings(
        _env_file=None,
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr("rev_race_audit_key_0123456789abcdef_XYZ"),
        recovery_retry_backoff_seconds=backoff,
    )


def _valid_snapshot(effect: PolicyEffect = PolicyEffect.ALLOW) -> dict:
    return {
        "snapshot_version": 1,
        "final_effect": effect.value,
        "reason_code": f"MATCHED_{effect.value}_POLICY",
        "winning_policy_id": str(uuid4()),
        "winning_policy_version": 1,
        "effective_max_risk_score_for_auto_approve": 49,
        "effective_approval_timeout_minutes": None,
        "approval_reason": None,
        "approval_timeout_policy_id": None,
        "evaluated_policy_count": 1,
        "policies": [
            {
                "policy_id": str(uuid4()),
                "name": "Race Policy",
                "version": 1,
                "priority": 10,
                "action_type": "inventory.update",
                "effect": effect.value,
                "rules_sha256": "deadbeef",
                "matched": True,
                "reason_code": "MATCHED",
                "reason": "matched",
                "details": {},
            }
        ],
    }


def _seed_execution_with_decision(
    session: Session,
    agent_ids: list[UUID],
    *,
    action_type: str = "inventory.update",
    exec_status: ExecutionState = ExecutionState.FAILED,
    action_status: ActionState = ActionState.FAILED,
    attempt_status: ExecutionAttemptStatus = ExecutionAttemptStatus.FAILED,
    error_type: str = "VALIDATION_ERROR",
    recovery_action: RecoveryAction = RecoveryAction.RETRY,
    decision_status: RecoveryDecisionStatus = RecoveryDecisionStatus.APPROVED,
    extra_audits: tuple[str, ...] = (),
) -> tuple[Agent, Execution, RecoveryDecision]:
    now = utc_now()
    agent = Agent(
        name=f"race-{uuid4().hex[:10]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)

    action = ActionRequest(
        agent_id=agent.id,
        action_type=action_type,
        name="Race audit action",
        requested_payload={"order_id": "ord_race", "amount": 15},
        context={},
        idempotency_key=f"caller-{uuid4().hex}",
        status=action_status.value,
        policy_snapshot=_valid_snapshot(PolicyEffect.ALLOW),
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
        status=exec_status.value,
        idempotency_key=f"ag_exec_{uuid4().hex}",
        started_at=now - timedelta(seconds=30),
        completed_at=(
            now - timedelta(seconds=20) if exec_status is ExecutionState.FAILED else None
        ),
    )
    session.add(execution)
    session.flush()

    attempt = ExecutionAttempt(
        execution_id=execution.id,
        attempt_number=1,
        status=attempt_status.value,
        started_at=now - timedelta(seconds=30),
        completed_at=now - timedelta(seconds=20),
        error_type=error_type,
    )
    session.add(attempt)
    session.flush()

    for ev_type in extra_audits:
        session.add(
            AuditEvent(
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent.id,
                event_type=ev_type,
                actor_type=AuditActorType.SYSTEM.value,
                actor_id="seed",
                description=ev_type,
                event_data={},
                correlation_id=action.correlation_id,
            )
        )

    # Set earliest_retry_at in the past without sleeping so tests use pure synchronization.
    decision = RecoveryDecision(
        id=uuid4(),
        execution_id=execution.id,
        execution_attempt_id=attempt.id,
        recovery_action=recovery_action.value,
        reason="race test decision",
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
        status=decision_status.value,
        decided_by="recovery-engine" if decision_status != RecoveryDecisionStatus.PENDING else None,
        decided_at=now if decision_status != RecoveryDecisionStatus.PENDING else None,
        created_at=now,
        updated_at=now,
    )
    session.add(decision)
    session.commit()
    return agent, execution, decision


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


def _caps() -> AdapterCapabilities:
    return AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
    )


def test_cancel_retry_blocked_during_provider_call_and_finalize_succeeds(
    pg_agents: list[UUID],
) -> None:
    """Tests 2, 3, 4: cancel blocked while provider runs; SUCCEEDED finalizes to EXECUTED."""
    provider_entered = threading.Event()
    release_provider = threading.Event()

    def _blocking_execute(_cmd):
        provider_entered.set()
        assert release_provider.wait(timeout=5.0)
        return AdapterResult(
            outcome=AdapterOutcome.SUCCEEDED,
            external_reference="mock_ok_after_blocked_cancel",
            result_summary={"status": "ok"},
        )

    adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update"}),
        capabilities=_caps(),
        outcome_resolver=_blocking_execute,
    )
    svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(adapter,)),
        settings=_settings(),
    )

    with get_session_factory()() as s:
        _, execution, decision = _seed_execution_with_decision(s, pg_agents)
        exec_id, dec_id = execution.id, decision.id

    def _run_execute():
        with get_session_factory()() as s_exec:
            return svc.execute_decision(s_exec, reviewer=_REV_A, decision_id=dec_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_run_execute)
        assert provider_entered.wait(timeout=5.0)

        # Provider is blocked outside DB TX; Phase 1 committed STARTED attempt.
        # Concurrent cancellation on a SEPARATE session MUST be rejected!
        with get_session_factory()() as s_cancel, pytest.raises(ConflictError) as exc_info:
            svc.cancel_decision(s_cancel, reviewer=_REV_B, decision_id=dec_id)
        assert exc_info.value.code == "RECOVERY_OPERATION_ALREADY_STARTED"

        # Release provider -> Phase 3 MUST finalize EXECUTED.
        release_provider.set()
        result = future.result(timeout=5.0)

    assert result.decision.status is RecoveryDecisionStatus.EXECUTED
    assert result.execution_status is ExecutionState.SUCCEEDED

    with get_session_factory()() as s_check:
        row = s_check.get(RecoveryDecision, dec_id)
        assert row.status == RecoveryDecisionStatus.EXECUTED.value
        ev_types = [
            ev.event_type
            for ev in s_check.execute(select(AuditEvent).where(AuditEvent.execution_id == exec_id))
            .scalars()
            .all()
        ]
        assert "recovery.decision_cancelled" not in ev_types
        assert "recovery.decision_executed" in ev_types

        # Terminal decision remains immutable.
        with pytest.raises(ConflictError):
            svc.cancel_decision(s_check, reviewer=_REV_B, decision_id=dec_id)


def test_cancel_retry_blocked_after_timeout_and_completed_attempt(
    pg_agents: list[UUID],
) -> None:
    """Tests 2, 5: cancel rejected when attempt is TIMEOUT (APPROVED kept) or already completed."""
    timeout_adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update"}),
        capabilities=_caps(),
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.TIMEOUT,
            error_type="TimeoutError",
        ),
    )
    svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(timeout_adapter,)),
        settings=_settings(),
    )

    with get_session_factory()() as s:
        _, execution, decision = _seed_execution_with_decision(s, pg_agents)
        exec_id, dec_id = execution.id, decision.id

    with get_session_factory()() as s_exec:
        res = svc.execute_decision(s_exec, reviewer=_REV_A, decision_id=dec_id)
        assert res.decision.status is RecoveryDecisionStatus.APPROVED
        assert res.execution_status is ExecutionState.UNKNOWN

    # Attempting to cancel APPROVED decision whose recovery attempt timed out MUST be rejected.
    with get_session_factory()() as s_cancel, pytest.raises(ConflictError) as exc_info:
        svc.cancel_decision(s_cancel, reviewer=_REV_B, decision_id=dec_id)
    assert exc_info.value.code == "RECOVERY_OPERATION_ALREADY_STARTED"

    with get_session_factory()() as s_check:
        assert s_check.get(RecoveryDecision, dec_id).status == RecoveryDecisionStatus.APPROVED.value
        assert s_check.get(Execution, exec_id).status == ExecutionState.UNKNOWN.value


def test_cancel_reconcile_blocked_while_reconciliation_active(
    pg_agents: list[UUID],
) -> None:
    """Test 6: cancel approved RECONCILE blocked during active reconciliation provider lookup."""
    lookup_entered = threading.Event()
    release_lookup = threading.Event()

    def _blocking_reconcile(_key, _ref):
        lookup_entered.set()
        assert release_lookup.wait(timeout=5.0)
        return ReconciliationOutcome.FAILED

    adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update"}),
        capabilities=_caps(),
        reconcile_resolver=_blocking_reconcile,
    )
    svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(adapter,)),
        settings=_settings(),
    )

    with get_session_factory()() as s:
        _, execution, decision = _seed_execution_with_decision(
            s,
            pg_agents,
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_status=ExecutionAttemptStatus.TIMEOUT,
            error_type="TimeoutError",
            recovery_action=RecoveryAction.RECONCILE,
            extra_audits=("execution.outcome_unknown",),
        )
        exec_id, dec_id = execution.id, decision.id

    def _run_reconcile():
        with get_session_factory()() as s_rec:
            return svc.execute_decision(s_rec, reviewer=_REV_A, decision_id=dec_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_run_reconcile)
        assert lookup_entered.wait(timeout=5.0)

        with get_session_factory()() as s_cancel, pytest.raises(ConflictError) as exc_info:
            svc.cancel_decision(s_cancel, reviewer=_REV_B, decision_id=dec_id)
        assert exc_info.value.code == "RECONCILIATION_ALREADY_IN_PROGRESS"

        release_lookup.set()
        res = future.result(timeout=5.0)

    assert res.decision.status is RecoveryDecisionStatus.EXECUTED
    assert res.reconciliation_outcome is ReconciliationOutcome.FAILED

    with get_session_factory()() as s_check:
        ev_types = [
            ev.event_type
            for ev in s_check.execute(select(AuditEvent).where(AuditEvent.execution_id == exec_id))
            .scalars()
            .all()
        ]
        assert "recovery.decision_cancelled" not in ev_types
        assert "recovery.decision_executed" in ev_types


def test_unstarted_approved_pending_cancel_and_concurrent_approve_vs_cancel(
    pg_agents: list[UUID],
) -> None:
    """Tests 1, 7, 8: unstarted APPROVED/PENDING cancel succeeds; approve vs cancel serializes."""
    svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(MockExecutionAdapter(capabilities=_caps()),)),
        settings=_settings(),
    )

    with get_session_factory()() as s:
        _, _, dec_approved = _seed_execution_with_decision(
            s, pg_agents, decision_status=RecoveryDecisionStatus.APPROVED
        )
        _, _, dec_pending = _seed_execution_with_decision(
            s, pg_agents, decision_status=RecoveryDecisionStatus.PENDING
        )
        _, exec_race, dec_race = _seed_execution_with_decision(
            s, pg_agents, decision_status=RecoveryDecisionStatus.PENDING
        )
        approved_id, pending_id = dec_approved.id, dec_pending.id
        race_exec_id, race_id = exec_race.id, dec_race.id

    # Test 1: APPROVED RETRY with no recovery attempt started cancels cleanly.
    with get_session_factory()() as s1:
        r1 = svc.cancel_decision(s1, reviewer=_REV_A, decision_id=approved_id)
        assert r1.status is RecoveryDecisionStatus.CANCELLED

    # Test 7: Normal PENDING cancellation succeeds.
    with get_session_factory()() as s2:
        r2 = svc.cancel_decision(s2, reviewer=_REV_A, decision_id=pending_id)
        assert r2.status is RecoveryDecisionStatus.CANCELLED

    # Concurrent approve vs cancel on PENDING -> exactly one winner, zero contradictory audits.
    barrier = threading.Barrier(2)

    def _approve():
        with get_session_factory()() as sa:
            barrier.wait(timeout=5.0)
            try:
                svc.approve_decision(sa, reviewer=_REV_A, decision_id=race_id)
                return "approved"
            except ConflictError:
                return "conflict"

    def _cancel():
        with get_session_factory()() as sc:
            barrier.wait(timeout=5.0)
            try:
                svc.cancel_decision(sc, reviewer=_REV_B, decision_id=race_id)
                return "cancelled"
            except ConflictError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_approve)
        f2 = pool.submit(_cancel)
        outcomes = [f1.result(timeout=5.0), f2.result(timeout=5.0)]

    assert outcomes.count("conflict") <= 1
    with get_session_factory()() as s_check:
        row = s_check.get(RecoveryDecision, race_id)
        assert row.status in (
            RecoveryDecisionStatus.APPROVED.value,
            RecoveryDecisionStatus.CANCELLED.value,
        )
        # If approve won first then cancel ran second, both are legally serialized;
        # if cancel won first then approve MUST have hit conflict!
        if outcomes in (["approved", "cancelled"], ["conflict", "cancelled"]):
            assert row.status == RecoveryDecisionStatus.CANCELLED.value
        ev_types = [
            ev.event_type
            for ev in s_check.execute(
                select(AuditEvent).where(AuditEvent.execution_id == race_exec_id)
            )
            .scalars()
            .all()
        ]
        if row.status == RecoveryDecisionStatus.CANCELLED.value:
            assert "recovery.decision_cancelled" in ev_types
            # Audit must never show approval occurring without approve succeeding.
            if outcomes[0] == "conflict":
                assert "recovery.decision_approved" not in ev_types
