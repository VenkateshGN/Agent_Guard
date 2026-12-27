"""Week 9 Step 9C Phase 2: Live PostgreSQL 16 regression tests for C-01, M-04, and M-05.

Exercises:
- C-01: Attempt-scoped ``execution.reconciliation_absent`` + single-use APPROVED retry decisions
        (synthetic absence-capable test adapter ONLY — never Stripe!).
- M-04: Attempt-scoped ``execution.reconciled_failed`` preventing stale failure reconciliation
        from masking a newer unresolved ambiguous attempt.
- M-05: ``StripeRefundTestAdapter`` + ``LocalStripeProvider`` ``pending`` refund stays
        ``UNKNOWN`` with persisted ``external_reference``, then reconciles cleanly to
        ``succeeded`` (+ separate ``verify()``), ``failed``, or ``canceled``.
"""

from __future__ import annotations

import time
from collections.abc import Generator
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    PolicyStatus,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.exceptions import ConflictError
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AgentPermission,
    Approval,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    Policy,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.diagnosis import FailureCertainty, FailureDiagnosisService
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    ReconciliationOutcome,
    VerificationOutcome,
)
from app.modules.execution.adapters.stripe_refund import StripeRefundTestAdapter
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.service import ExecutionService
from app.modules.execution.verification import OutcomeVerificationService
from app.modules.recovery import (
    RecoveryDecisionService,
    RecoveryEligibility,
)
from examples.local_stripe_provider import LocalStripeProvider
from tests.integration.failure_injection import FaultInjectingAdapter, FaultScriptStep

pytestmark = pytest.mark.integration

_REV = AuthenticatedReviewer(reviewer_id="phase2-reviewer")
_SYNTHETIC_STRIPE_KEY = "sk_" + "test_" + "51Phase2PendingTestKey12345"


def _settings(*, backoff_seconds: float = 1.0) -> Settings:
    base = get_settings()
    return Settings(
        _env_file=None,
        app_env="test",
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr("r" * 40),
        execution_isolation_enabled=False,
        recovery_max_retry_attempts=3,
        recovery_retry_backoff_seconds=backoff_seconds,
        reconciliation_backoff_seconds=backoff_seconds,
        reconciliation_max_attempts=3,
        verification_backoff_seconds=1.0,
    )


def _cleanup(agent_ids: list[UUID], policy_ids: list[UUID]) -> None:
    if not agent_ids and not policy_ids:
        return
    with get_session_factory()() as session:
        if agent_ids:
            action_ids = list(
                session.execute(
                    select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids))
                )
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
                session.execute(delete(Approval).where(Approval.action_id.in_(action_ids)))
                session.execute(
                    delete(RiskAssessment).where(RiskAssessment.action_id.in_(action_ids))
                )
                session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
            session.execute(delete(AgentPermission).where(AgentPermission.agent_id.in_(agent_ids)))
            session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
            session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        if policy_ids:
            session.execute(delete(Policy).where(Policy.id.in_(policy_ids)))
        session.commit()


@pytest.fixture
def pg_cleanup() -> Generator[tuple[list[UUID], list[UUID]], None, None]:
    try:
        with get_engine().connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")
    agent_ids: list[UUID] = []
    policy_ids: list[UUID] = []
    try:
        yield agent_ids, policy_ids
    finally:
        _cleanup(agent_ids, policy_ids)


def _seed_approved_action(
    session: Session,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    action_type: str,
    payload: dict,
    policy_effect: PolicyEffect = PolicyEffect.ALLOW,
) -> tuple[Agent, ActionRequest]:
    settings = _settings()
    agent = Agent(
        name=f"p2-{uuid4().hex[:8]}",
        status=AgentStatus.ACTIVE.value,
        environment=AgentEnvironment.DEVELOPMENT.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)

    generated = generate_api_key(
        environment=AgentEnvironment.DEVELOPMENT,
        pepper=settings.api_key_pepper.get_secret_value(),
        algorithm=APIKeyHashAlgorithm.HMAC_SHA256,
    )
    session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name="p2-key",
            key_prefix=generated.key_prefix,
            key_hash=generated.key_hash,
            hash_algorithm=generated.hash_algorithm,
        )
    )
    policy = Policy(
        name=f"p2-pol-{uuid4().hex[:8]}",
        version=1,
        action_type=action_type,
        effect=policy_effect.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"schema_version": 1},
    )
    session.add(policy)
    session.flush()
    policy_ids.append(policy.id)
    session.add(
        AgentPermission(
            agent_id=agent.id,
            policy_id=policy.id,
            is_active=True,
            granted_by="phase2-test",
        )
    )
    now = utc_now()
    action = ActionRequest(
        agent_id=agent.id,
        action_type=action_type,
        name=f"Phase 2 {action_type}",
        requested_payload=payload,
        context={"source": "phase2-test"},
        idempotency_key=f"idem-p2-{uuid4().hex}",
        status=ActionState.APPROVED.value,
        policy_snapshot={
            "snapshot_version": 1,
            "final_effect": policy_effect.value,
            "reason_code": "MATCHED_ALLOW_POLICY",
            "winning_policy_id": str(policy.id),
            "winning_policy_version": policy.version,
            "effective_max_risk_score_for_auto_approve": 49,
            "effective_approval_timeout_minutes": None,
            "approval_reason": None,
            "approval_timeout_policy_id": None,
            "evaluated_policy_count": 1,
            "policies": [
                {
                    "policy_id": str(policy.id),
                    "name": policy.name,
                    "version": policy.version,
                    "priority": policy.priority,
                    "action_type": action_type,
                    "effect": policy_effect.value,
                    "rules_sha256": "abc123",
                    "matched": True,
                    "reason_code": "MATCHED",
                    "reason": "matched",
                    "details": {},
                }
            ],
        },
        correlation_id=f"corr-p2-{uuid4().hex[:10]}",
    )
    session.add(action)
    session.flush()
    session.add(
        RiskAssessment(
            action_id=action.id,
            risk_score=10,
            risk_level=RiskLevel.LOW.value,
            reason="low test risk",
            factors={},
        )
    )
    if policy_effect is PolicyEffect.REQUIRE_APPROVAL:
        session.add(
            Approval(
                action_id=action.id,
                status=ApprovalStatus.APPROVED.value,
                requested_at=now - timedelta(seconds=5),
                decided_at=now,
                approver_id=_REV.reviewer_id,
                expires_at=now + timedelta(hours=1),
            )
        )
    session.commit()
    session.refresh(agent)
    session.refresh(action)
    return agent, action


def test_c01_live_pg_attempt_scoped_absent_and_single_use_retry_decision(
    pg_cleanup: tuple[list[UUID], list[UUID]],
) -> None:
    """C-01: ABSENT for Attempt #1 cannot authorize blind retry after Attempt #2 TIMEOUT."""
    agent_ids, policy_ids = pg_cleanup
    settings = _settings(backoff_seconds=1.0)
    adapter = FaultInjectingAdapter(
        execute_steps=[
            # Attempt #1 times out cleanly (zero side effect).
            FaultScriptStep(kind="TIMEOUT", error_type="TimeoutError"),
            # Attempt #2 commits the side effect, then times out (response lost!).
            FaultScriptStep(kind="ACCEPTED_THEN_TIMEOUT", error_type="TimeoutError"),
            # Attempt #3 must never happen without fresh Attempt #2 reconciliation.
            FaultScriptStep(kind="SUCCEEDED", external_reference="should_never_run"),
        ],
        reconcile_outcomes=[
            # Reconcile #1 confirms Attempt #1 was ABSENT.
            ReconciliationOutcome.ABSENT,
            # Reconcile #2 (after Attempt #2 TIMEOUT) confirms side effect is UNKNOWN/INDETERMINATE.
            ReconciliationOutcome.INDETERMINATE,
        ],
        capabilities=AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=True,
            supports_retry_after_failed=True,
            supports_outcome_verification=True,
        ),
        supported_action_types=frozenset({"inventory.update"}),
    )
    registry = AdapterRegistry(adapters=(adapter,))
    exec_svc = ExecutionService(adapter_registry=registry, settings=settings)
    recon_svc = ReconciliationService(adapter_registry=registry, settings=settings)
    rec_svc = RecoveryDecisionService(adapter_registry=registry, settings=settings)

    with get_session_factory()() as s:
        agent, action = _seed_approved_action(
            s,
            agent_ids,
            policy_ids,
            action_type="inventory.update",
            payload={"sku": "phase2-c01"},
        )

    # 1. Execute Attempt #1 -> TIMEOUT -> Execution=UNKNOWN.
    with get_session_factory()() as s:
        exec_out = exec_svc.execute_action(s, agent=agent, action_id=action.id)
        exec_id = exec_out.response.id
        assert exec_out.response.status is ExecutionState.UNKNOWN

    with get_session_factory()() as s:
        exec_row = s.get(Execution, exec_id)
        assert exec_row is not None
        original_idem_key = exec_row.idempotency_key
        att1 = (
            s.execute(select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id))
            .scalars()
            .one()
        )
        att1_id = att1.id

    # 2. Reconcile Attempt #1 -> ABSENT bound strictly to Attempt #1.
    with get_session_factory()() as s:
        r1 = recon_svc.reconcile_execution(s, execution_id=exec_id)
        assert r1.outcome is ReconciliationOutcome.ABSENT

    with get_session_factory()() as s:
        absent_ev = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == exec_id,
                    AuditEvent.event_type == "execution.reconciliation_absent",
                )
            )
            .scalars()
            .one()
        )
        assert absent_ev.event_data["reconciled_attempt_id"] == str(att1_id)
        assert absent_ev.event_data["reconciled_attempt_number"] == 1

    # 3. Create auto-APPROVED RETRY decision D1 based on Attempt #1's ABSENT evidence.
    with get_session_factory()() as s:
        d1 = rec_svc.create_decision(s, agent=agent, execution_id=exec_id)
        assert d1.recovery_action is RecoveryAction.RETRY
        assert d1.status is RecoveryDecisionStatus.APPROVED

    # Advance earliest_retry_at in snapshot back so backoff window passes.
    with get_session_factory()() as s:
        dec_row = s.get(RecoveryDecision, d1.id)
        assert dec_row is not None
        details = dict(dec_row.details)
        details["earliest_retry_at"] = (utc_now() - timedelta(seconds=5)).isoformat()
        s.execute(
            update(RecoveryDecision).where(RecoveryDecision.id == d1.id).values(details=details)
        )
        s.commit()

    # 4. Execute D1 -> Attempt #2 commits side effect then TIMES OUT (response lost).
    with get_session_factory()() as s:
        retry_res = rec_svc.execute_decision(s, reviewer=_REV, decision_id=d1.id)
        assert retry_res.execution_status is ExecutionState.UNKNOWN
        assert retry_res.decision.status is RecoveryDecisionStatus.APPROVED
    assert adapter.side_effect_count == 1
    assert adapter.execute_calls == 2

    # 5. Re-executing D1 MUST be rejected with RECOVERY_DECISION_ALREADY_ATTEMPTED (no Attempt #3!).
    with get_session_factory()() as s, pytest.raises(ConflictError) as exc_info:
        rec_svc.execute_decision(s, reviewer=_REV, decision_id=d1.id)
    assert exc_info.value.code == "RECOVERY_DECISION_ALREADY_ATTEMPTED"
    assert adapter.execute_calls == 2
    assert adapter.side_effect_count == 1

    # 6. Cancel D1 (Wait: D1 cannot be cancelled once Attempt #2 ran, so verify diagnosis &
    #    direct evaluator both refuse to treat Attempt #1 ABSENT as valid for Attempt #2).
    with get_session_factory()() as s:
        attempts = list(
            s.execute(
                select(ExecutionAttempt)
                .where(ExecutionAttempt.execution_id == exec_id)
                .order_by(ExecutionAttempt.attempt_number.asc())
            )
            .scalars()
            .all()
        )
        assert len(attempts) == 2
        exec_row = s.get(Execution, exec_id)
        assert exec_row is not None
        assert exec_row.idempotency_key == original_idem_key
        audits = list(
            s.execute(select(AuditEvent).where(AuditEvent.execution_id == exec_id)).scalars().all()
        )
        diag = FailureDiagnosisService().diagnose_for_reviewer(s, execution_id=exec_id)
        assert diag.certainty is FailureCertainty.POTENTIALLY_EXECUTED
        assert diag.may_have_executed is True

        # Direct eligibility check with Attempt #1 ABSENT MUST block RETRY for Attempt #2.
        from app.modules.recovery.policy_evaluator import RecoveryPolicyEvaluator

        act = s.get(ActionRequest, action.id)
        ag = s.get(Agent, agent.id)
        risk = s.execute(
            select(RiskAssessment).where(RiskAssessment.action_id == action.id)
        ).scalar_one()
        eval_retry = RecoveryPolicyEvaluator(settings=settings).evaluate(
            recovery_action=RecoveryAction.RETRY,
            agent=ag,
            action=act,
            execution=exec_row,
            attempts=attempts,
            audit_events=audits,
            risk_assessment=risk,
            diagnosis=diag,
            adapter_capabilities=adapter.capabilities,
        )
        assert eval_retry.eligibility is RecoveryEligibility.INELIGIBLE

    # 7. Fresh reconciliation on Attempt #2 returns INDETERMINATE bound to Attempt #2,
    #    keeping Attempt #2 UNKNOWN and side_effect_count == 1 (zero blind Attempt #3).
    with get_session_factory()() as s:
        r2 = recon_svc.reconcile_execution(s, execution_id=exec_id)
        assert r2.outcome is ReconciliationOutcome.INDETERMINATE
        assert r2.execution_status is ExecutionState.UNKNOWN
    with get_session_factory()() as s:
        indet_ev = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == exec_id,
                    AuditEvent.event_type == "execution.reconciliation_indeterminate",
                )
            )
            .scalars()
            .one()
        )
        assert indet_ev.event_data["reconciled_attempt_id"] == str(attempts[1].id)
        assert indet_ev.event_data["reconciled_attempt_number"] == 2
    assert adapter.execute_calls == 2
    assert adapter.side_effect_count == 1


def test_m04_live_pg_reconciled_failed_is_attempt_scoped(
    pg_cleanup: tuple[list[UUID], list[UUID]],
) -> None:
    """M-04: reconciled_failed on Attempt #1 cannot mask unreconciled Attempt #2 TIMEOUT."""
    agent_ids, policy_ids = pg_cleanup
    with get_session_factory()() as s:
        agent, action = _seed_approved_action(
            s,
            agent_ids,
            policy_ids,
            action_type="inventory.update",
            payload={"sku": "phase2-m04"},
        )
        now = utc_now()
        execution = Execution(
            action_id=action.id,
            status=ExecutionState.FAILED.value,
            idempotency_key=f"ag_exec_m04_{uuid4().hex}",
            started_at=now - timedelta(seconds=30),
            completed_at=now,
        )
        action.status = ActionState.FAILED.value
        s.add(execution)
        s.flush()
        att1 = ExecutionAttempt(
            execution_id=execution.id,
            attempt_number=1,
            status=ExecutionAttemptStatus.TIMEOUT.value,
            started_at=now - timedelta(seconds=30),
            completed_at=now - timedelta(seconds=25),
            error_type="TimeoutError",
        )
        att2 = ExecutionAttempt(
            execution_id=execution.id,
            attempt_number=2,
            status=ExecutionAttemptStatus.TIMEOUT.value,
            started_at=now - timedelta(seconds=20),
            completed_at=now - timedelta(seconds=15),
            error_type="TimeoutError",
        )
        att3 = ExecutionAttempt(
            execution_id=execution.id,
            attempt_number=3,
            status=ExecutionAttemptStatus.FAILED.value,
            started_at=now - timedelta(seconds=10),
            completed_at=now,
            error_type="VALIDATION_ERROR",
        )
        s.add_all([att1, att2, att3])
        s.flush()
        # Only Attempt #1 was reconciled FAILED; Attempt #2 remains unreconciled!
        s.add(
            AuditEvent(
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent.id,
                event_type="execution.reconciled_failed",
                actor_type=AuditActorType.SYSTEM.value,
                actor_id="reconciliation-service",
                description="attempt 1 reconciled failed",
                event_data={"reconciled_attempt_id": str(att1.id), "reconciled_attempt_number": 1},
                correlation_id=action.correlation_id,
            )
        )
        s.commit()
        exec_id = execution.id

    with get_session_factory()() as s:
        diag = FailureDiagnosisService().diagnose_for_reviewer(s, execution_id=exec_id)
        assert diag.certainty is not FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
        assert diag.may_have_executed is True


@pytest.mark.parametrize("settled_status", ("succeeded", "failed", "canceled"))
def test_m05_live_pg_stripe_pending_refund_lifecycle_transitions(
    pg_cleanup: tuple[list[UUID], list[UUID]],
    settled_status: str,
) -> None:
    """M-05: pending Stripe refund stays UNKNOWN with external_ref, then reconciles cleanly."""
    agent_ids, policy_ids = pg_cleanup
    settings = _settings(backoff_seconds=1.0)

    with LocalStripeProvider() as provider:
        provider.set_mode("pending")
        adapter = StripeRefundTestAdapter(
            api_key=_SYNTHETIC_STRIPE_KEY,
            api_base_url=provider.base_url,
            max_refund_amount_minor=100_000,
        )
        registry = AdapterRegistry(adapters=(adapter,))
        exec_svc = ExecutionService(adapter_registry=registry, settings=settings)
        recon_svc = ReconciliationService(adapter_registry=registry, settings=settings)
        verify_svc = OutcomeVerificationService(adapter_registry=registry, settings=settings)

        order_id = f"ORD-P2-{settled_status.upper()}"
        with get_session_factory()() as s:
            agent, action = _seed_approved_action(
                s,
                agent_ids,
                policy_ids,
                action_type="payment.refund",
                payload={
                    "order_id": order_id,
                    "amount": 2500,
                    "currency": "USD",
                    "payment_intent_id": "pi_demo_p2_pending123",
                },
                policy_effect=PolicyEffect.REQUIRE_APPROVAL,
            )

        # 1. Execute -> provider returns status="pending" -> UNKNOWN (NOT SUCCEEDED/COMPLETED!).
        with get_session_factory()() as s:
            out = exec_svc.execute_action(s, agent=agent, action_id=action.id)
            exec_id = out.response.id
            assert out.response.status is ExecutionState.UNKNOWN
            assert out.response.external_reference == "re_demo_000001"
            assert out.response.completed_at is None
            assert out.response.verified_at is None

        with get_session_factory()() as s:
            act_row = s.get(ActionRequest, action.id)
            assert act_row is not None
            assert act_row.status == ActionState.EXECUTING.value

        # 2. Reconcile while still pending -> INDETERMINATE, remains UNKNOWN.
        with get_session_factory()() as s:
            r_pending = recon_svc.reconcile_execution(s, execution_id=exec_id)
            assert r_pending.outcome is ReconciliationOutcome.INDETERMINATE
            assert r_pending.execution_status is ExecutionState.UNKNOWN
            assert r_pending.action_status is ActionState.EXECUTING

        # 3. Provider settles refund -> wait past 1s backoff -> reconcile again.
        provider.settle_refund("re_demo_000001", status=settled_status)
        time.sleep(1.1)

        with get_session_factory()() as s:
            r_settled = recon_svc.reconcile_execution(s, execution_id=exec_id)
            if settled_status == "succeeded":
                assert r_settled.outcome is ReconciliationOutcome.SUCCEEDED
                assert r_settled.execution_status is ExecutionState.SUCCEEDED
                assert r_settled.action_status is ActionState.COMPLETED
            else:
                assert r_settled.outcome is ReconciliationOutcome.FAILED
                assert r_settled.execution_status is ExecutionState.FAILED
                assert r_settled.action_status is ActionState.FAILED

        if settled_status == "succeeded":
            with get_session_factory()() as s:
                exec_pre_verify = s.get(Execution, exec_id)
                assert exec_pre_verify is not None
                assert exec_pre_verify.verified_at is None
            with get_session_factory()() as s:
                v = verify_svc.verify_execution(s, execution_id=exec_id)
                assert v.outcome is VerificationOutcome.VERIFIED
                assert v.verified_at is not None

        assert provider.snapshot().side_effect_count == 1
