"""Unit tests for Week 5 Step 5D Recovery Policy Evaluator."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RiskLevel,
)
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.risk_assessment import RiskAssessment
from app.modules.diagnosis.schemas import (
    DiagnosisResult,
    FailureCategory,
    FailureCertainty,
    FailureSeverity,
)
from app.modules.execution.adapters.base import AdapterCapabilities
from app.modules.recovery import (
    PolicyAuthorizationStatus,
    RecoveryEligibility,
    RecoveryPolicyEvaluator,
    is_financial_action,
    validate_policy_snapshot,
)


def _now() -> datetime:
    return datetime(2026, 12, 24, 14, 0, 0, tzinfo=UTC)


def _settings(*, max_retry_attempts: int = 3) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        recovery_max_retry_attempts=max_retry_attempts,
    )


def _snapshot(
    effect: PolicyEffect | str = PolicyEffect.ALLOW,
    *,
    risk_cap: int = 49,
    winning_id: str | None = "pol-1",
    winning_version: int | None = 1,
    policies: list[dict[str, Any]] | None = None,
    version: Any = 1,
    reason_code: str = "MATCHED_ALLOW_POLICY",
) -> dict[str, Any]:
    entries = (
        policies
        if policies is not None
        else [
            {
                "policy_id": winning_id or "pol-1",
                "name": "Default Policy",
                "version": winning_version or 1,
                "priority": 10,
                "action_type": "inventory.write",
                "effect": effect.value if isinstance(effect, PolicyEffect) else effect,
                "rules_sha256": "abc123",
                "matched": True,
                "reason_code": "MATCHED",
                "reason": "matched",
                "details": {},
            }
        ]
    )
    return {
        "snapshot_version": version,
        "final_effect": effect.value if isinstance(effect, PolicyEffect) else effect,
        "reason_code": reason_code,
        "winning_policy_id": winning_id,
        "winning_policy_version": winning_version,
        "effective_max_risk_score_for_auto_approve": risk_cap,
        "effective_approval_timeout_minutes": None,
        "approval_reason": None,
        "approval_timeout_policy_id": None,
        "evaluated_policy_count": len(entries),
        "policies": entries,
    }


def _risk(
    *,
    score: int = 10,
    level: RiskLevel | str = RiskLevel.LOW,
    action_id=None,
) -> RiskAssessment:
    return RiskAssessment(
        id=uuid4(),
        action_id=action_id or uuid4(),
        risk_score=score,
        risk_level=level.value if isinstance(level, RiskLevel) else level,
        reason="test risk",
        factors={},
        created_at=_now(),
    )


def _bundle(
    *,
    action_type: str = "inventory.update",
    agent_status: AgentStatus = AgentStatus.ACTIVE,
    action_status: ActionState = ActionState.FAILED,
    exec_status: ExecutionState = ExecutionState.FAILED,
    policy_snapshot: Any = None,
    attempt_statuses: tuple[ExecutionAttemptStatus, ...] = (ExecutionAttemptStatus.FAILED,),
    attempt_ext_ref: str | None = None,
    exec_ext_ref: str | None = None,
    exec_verified_at: datetime | None = None,
    audit_types: tuple[str, ...] = (),
    diag_category: FailureCategory = FailureCategory.VALIDATION_FAILURE,
    diag_certainty: FailureCertainty = FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
    diag_may_have_executed: bool = False,
    risk_assessment: RiskAssessment | None | str = "DEFAULT_LOW",
    capabilities: AdapterCapabilities | None = None,
):
    ts = _now()
    agent = Agent(
        id=uuid4(),
        name="unit-agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=agent_status.value,
    )
    snap = _snapshot() if policy_snapshot is None else policy_snapshot
    action = ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type=action_type,
        name="Recovery eval test",
        requested_payload={"secret_payload": "NEVER_LEAK"},
        context={"ctx_secret": "NEVER_LEAK_CTX"},
        idempotency_key="caller_idem_secret",
        status=action_status.value,
        policy_snapshot=snap if isinstance(snap, dict) else {},
        correlation_id="corr_rec_unit",
        created_at=ts,
        updated_at=ts,
    )
    if policy_snapshot is not None and not isinstance(policy_snapshot, dict):
        action.policy_snapshot = policy_snapshot  # type: ignore[assignment]
    execution = Execution(
        id=uuid4(),
        action_id=action.id,
        status=exec_status.value,
        idempotency_key="ag_exec_INTERNAL_SECRET",
        external_reference=exec_ext_ref,
        started_at=ts - timedelta(seconds=10),
        completed_at=(
            ts - timedelta(seconds=5)
            if exec_status in (ExecutionState.SUCCEEDED, ExecutionState.FAILED)
            else None
        ),
        verified_at=exec_verified_at,
        result={},
        error={},
        created_at=ts,
        updated_at=ts,
    )
    attempts = [
        ExecutionAttempt(
            id=uuid4(),
            execution_id=execution.id,
            attempt_number=idx,
            status=st.value,
            started_at=ts - timedelta(seconds=20 - idx),
            completed_at=ts - timedelta(seconds=19 - idx)
            if st is not ExecutionAttemptStatus.STARTED
            else None,
            external_reference=attempt_ext_ref if idx == len(attempt_statuses) else None,
            error_type="VALIDATION_ERROR"
            if st is ExecutionAttemptStatus.FAILED
            else "TimeoutError",
            created_at=ts,
        )
        for idx, st in enumerate(attempt_statuses, start=1)
    ]
    audits = [
        AuditEvent(
            id=uuid4(),
            action_id=action.id,
            execution_id=execution.id,
            agent_id=agent.id,
            event_type=ev_type,
            actor_type=AuditActorType.SYSTEM.value,
            actor_id="test",
            description=ev_type,
            event_data=(
                {"reconciled_attempt_id": str(attempts[-1].id)}
                if attempts
                and ev_type
                in (
                    "execution.reconciled_succeeded",
                    "execution.reconciled_failed",
                    "execution.reconciliation_absent",
                    "execution.reconciliation_indeterminate",
                )
                else {}
            ),
            correlation_id="corr_rec_unit",
            created_at=ts + timedelta(seconds=idx),
        )
        for idx, ev_type in enumerate(audit_types)
    ]
    if risk_assessment == "DEFAULT_LOW":
        risk = _risk(score=15, level=RiskLevel.LOW, action_id=action.id)
    else:
        risk = risk_assessment  # type: ignore[assignment]
    diagnosis = DiagnosisResult(
        execution_id=execution.id,
        action_id=action.id,
        category=diag_category,
        severity=FailureSeverity.LOW,
        certainty=diag_certainty,
        summary="sanitized summary",
        evidence=[],
        may_have_executed=diag_may_have_executed,
        latest_attempt_number=len(attempts) if attempts else None,
        diagnosed_at=ts,
    )
    caps = (
        capabilities
        if capabilities is not None
        else AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=True,
            supports_retry_after_failed=True,
            supports_outcome_verification=False,
        )
    )
    return agent, action, execution, attempts, audits, risk, diagnosis, caps


def _eval(
    bundle,
    strategy: RecoveryAction = RecoveryAction.RETRY,
    *,
    max_retry_attempts: int = 3,
):
    agent, action, execution, attempts, audits, risk, diagnosis, caps = bundle
    evaluator = RecoveryPolicyEvaluator(settings=_settings(max_retry_attempts=max_retry_attempts))
    return evaluator.evaluate(
        recovery_action=strategy,
        agent=agent,
        action=action,
        execution=execution,
        attempts=attempts,
        audit_events=audits,
        risk_assessment=risk,
        diagnosis=diagnosis,
        adapter_capabilities=caps,
        evaluated_at=_now(),
    )


def test_financial_action_namespace_detection_is_exact() -> None:
    for act in (
        "payment.refund",
        "PAYMENT.CAPTURE",
        "billing.charge",
        "refund.create",
        "payout.send",
        "invoice.issue",
    ):
        assert is_financial_action(act) is True
    for act in (
        "inventory.read",
        "inventory.payment",
        "payment_info.read",
        "nonpayment.refund",
        "payments.refund",
        "payment",
        "payment.",
        "",
        None,
    ):
        assert is_financial_action(act) is False


def test_allow_low_and_medium_nonfinancial_auto_approve_eligible() -> None:
    res_low = _eval(_bundle(risk_assessment=_risk(score=10, level=RiskLevel.LOW)))
    assert res_low.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE
    assert res_low.automatic_approval_eligible is True
    assert res_low.human_approval_required is False
    assert res_low.policy_authorization is PolicyAuthorizationStatus.ALLOW

    res_med = _eval(_bundle(risk_assessment=_risk(score=35, level=RiskLevel.MEDIUM)))
    assert res_med.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE
    assert res_med.automatic_approval_eligible is True


def test_policy_deny_and_missing_and_malformed_snapshots_fail_closed() -> None:
    # DENY cannot be overridden by human approval (even financial / high risk).
    deny_res = _eval(
        _bundle(
            action_type="payment.refund",
            risk_assessment=_risk(score=90, level=RiskLevel.CRITICAL),
            policy_snapshot=_snapshot(PolicyEffect.DENY, reason_code="MATCHED_DENY_POLICY"),
        )
    )
    assert deny_res.eligibility is RecoveryEligibility.INELIGIBLE
    assert deny_res.policy_authorization is PolicyAuthorizationStatus.DENY
    assert deny_res.automatic_approval_eligible is False
    assert deny_res.human_approval_required is False

    # Missing / empty snapshot.
    missing_res = _eval(_bundle(policy_snapshot={}))
    assert missing_res.eligibility is RecoveryEligibility.INELIGIBLE
    assert missing_res.policy_authorization is PolicyAuthorizationStatus.INVALID

    # Unsupported version.
    bad_ver = _eval(_bundle(policy_snapshot=_snapshot(version=99)))
    assert bad_ver.eligibility is RecoveryEligibility.INELIGIBLE
    assert bad_ver.policy_authorization is PolicyAuthorizationStatus.INVALID

    # Malformed effect.
    bad_eff = _eval(_bundle(policy_snapshot=_snapshot(effect="ALLOW_ALL")))
    assert bad_eff.eligibility is RecoveryEligibility.INELIGIBLE
    assert bad_eff.policy_authorization is PolicyAuthorizationStatus.INVALID

    # Invalid policy evidence alongside ALLOW.
    bad_ev = _snapshot(
        PolicyEffect.ALLOW,
        policies=[{"policy_id": "p1", "reason_code": "INVALID_RELEVANT_POLICY"}],
    )
    assert validate_policy_snapshot(bad_ev).status is PolicyAuthorizationStatus.INVALID

    # Missing winning_policy_id for ALLOW.
    inconsistent = _snapshot(PolicyEffect.ALLOW, winning_id=None, winning_version=None)
    assert validate_policy_snapshot(inconsistent).status is PolicyAuthorizationStatus.INVALID


def test_require_approval_and_financial_and_high_critical_and_missing_risk() -> None:
    # REQUIRE_APPROVAL policy.
    req = _eval(_bundle(policy_snapshot=_snapshot(PolicyEffect.REQUIRE_APPROVAL)))
    assert req.eligibility is RecoveryEligibility.HUMAN_APPROVAL_REQUIRED
    assert req.automatic_approval_eligible is False
    assert req.human_approval_required is True

    # Financial action even with LOW risk, ALLOW policy, confirmed zero side effect, all caps.
    fin = _eval(_bundle(action_type="payment.refund"))
    assert fin.eligibility is RecoveryEligibility.HUMAN_APPROVAL_REQUIRED
    assert fin.financial_action is True
    assert fin.automatic_approval_eligible is False
    assert fin.human_approval_required is True

    # HIGH and CRITICAL risk.
    for score, level in ((50, RiskLevel.HIGH), (85, RiskLevel.CRITICAL)):
        res = _eval(_bundle(risk_assessment=_risk(score=score, level=level)))
        assert res.eligibility is RecoveryEligibility.HUMAN_APPROVAL_REQUIRED
        assert res.automatic_approval_eligible is False
        assert res.human_approval_required is True

    # Missing risk assessment -> human approval required.
    miss = _eval(_bundle(risk_assessment=None))
    assert miss.eligibility is RecoveryEligibility.HUMAN_APPROVAL_REQUIRED
    assert miss.risk_level is None
    assert miss.automatic_approval_eligible is False

    # Invalid / inconsistent risk metadata -> fail closed INELIGIBLE.
    bad_risk = _eval(_bundle(risk_assessment=_risk(score=90, level=RiskLevel.LOW)))
    assert bad_risk.eligibility is RecoveryEligibility.INELIGIBLE
    assert bad_risk.automatic_approval_eligible is False
    assert bad_risk.human_approval_required is False

    # Risk score exceeds policy auto-approve cap (even when MEDIUM).
    capped = _eval(
        _bundle(
            policy_snapshot=_snapshot(PolicyEffect.ALLOW, risk_cap=20),
            risk_assessment=_risk(score=30, level=RiskLevel.MEDIUM),
        )
    )
    assert capped.eligibility is RecoveryEligibility.HUMAN_APPROVAL_REQUIRED


def test_inactive_agent_is_ineligible() -> None:
    res = _eval(_bundle(agent_status=AgentStatus.SUSPENDED))
    assert res.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "AGENT_NOT_ACTIVE" for r in res.reasons)


def test_retry_after_authoritative_absent_and_capability_gates() -> None:
    # Allowed when authoritative ABSENT + all 3 flags true.
    ok_bundle = _bundle(
        exec_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
        audit_types=("execution.outcome_unknown", "execution.reconciliation_absent"),
        diag_category=FailureCategory.NETWORK_TIMEOUT,
        diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
        diag_may_have_executed=True,
    )
    ok_res = _eval(ok_bundle, RecoveryAction.RETRY)
    assert ok_res.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE

    # Blocked when supports_retry_after_absent is False.
    no_retry_absent = _bundle(
        exec_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
        audit_types=("execution.outcome_unknown", "execution.reconciliation_absent"),
        diag_category=FailureCategory.NETWORK_TIMEOUT,
        diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
        diag_may_have_executed=True,
        capabilities=AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=False,
        ),
    )
    blocked = _eval(no_retry_absent, RecoveryAction.RETRY)
    assert blocked.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "CAPABILITY_RETRY_AFTER_ABSENT_UNSUPPORTED" for r in blocked.reasons)

    # Blocked when supports_retry_after_failed is False.
    no_retry_failed = _bundle(
        capabilities=AdapterCapabilities(supports_retry_after_failed=False),
    )
    blocked_f = _eval(no_retry_failed, RecoveryAction.RETRY)
    assert blocked_f.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "CAPABILITY_RETRY_AFTER_FAILED_UNSUPPORTED" for r in blocked_f.reasons)


def test_timeout_unknown_and_prior_ambiguous_attempt_block_retry() -> None:
    timeout_res = _eval(
        _bundle(
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
            diag_category=FailureCategory.NETWORK_TIMEOUT,
            diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
            diag_may_have_executed=True,
        ),
        RecoveryAction.RETRY,
    )
    assert timeout_res.eligibility is RecoveryEligibility.INELIGIBLE
    assert timeout_res.automatic_approval_eligible is False

    unknown_res = _eval(
        _bundle(
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_statuses=(ExecutionAttemptStatus.UNKNOWN,),
            diag_category=FailureCategory.UNKNOWN_FAILURE,
            diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
            diag_may_have_executed=True,
        ),
        RecoveryAction.RETRY,
    )
    assert unknown_res.eligibility is RecoveryEligibility.INELIGIBLE

    # Prior unresolved TIMEOUT prevents retry even if attempt 2 is FAILED.
    prior_ambig = _eval(
        _bundle(
            attempt_statuses=(ExecutionAttemptStatus.TIMEOUT, ExecutionAttemptStatus.FAILED),
        ),
        RecoveryAction.RETRY,
    )
    assert prior_ambig.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "RETRY_BLOCKED_BY_PRIOR_AMBIGUOUS_ATTEMPT" for r in prior_ambig.reasons)


def test_max_retry_attempts_enforces_total_attempt_count() -> None:
    at_limit = _eval(
        _bundle(
            attempt_statuses=(
                ExecutionAttemptStatus.FAILED,
                ExecutionAttemptStatus.FAILED,
                ExecutionAttemptStatus.FAILED,
            ),
        ),
        RecoveryAction.RETRY,
        max_retry_attempts=3,
    )
    assert at_limit.eligibility is RecoveryEligibility.INELIGIBLE
    assert at_limit.attempt_count == 3
    assert at_limit.max_retry_attempts == 3
    assert any(r.code == "MAX_RETRY_ATTEMPTS_EXCEEDED" for r in at_limit.reasons)

    below_limit = _eval(
        _bundle(
            attempt_statuses=(ExecutionAttemptStatus.FAILED, ExecutionAttemptStatus.FAILED),
        ),
        RecoveryAction.RETRY,
        max_retry_attempts=3,
    )
    assert below_limit.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE
    assert below_limit.attempt_count == 2
    assert below_limit.max_retry_attempts == 3


def test_reconcile_compensate_wait_escalate_no_action_semantics() -> None:
    # RECONCILE with lookup supported on UNKNOWN.
    rec_ok = _eval(
        _bundle(
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
            diag_category=FailureCategory.NETWORK_TIMEOUT,
            diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
            diag_may_have_executed=True,
        ),
        RecoveryAction.RECONCILE,
    )
    assert rec_ok.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE

    # RECONCILE without outcome lookup capability -> INELIGIBLE.
    rec_no_cap = _eval(
        _bundle(
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
            diag_category=FailureCategory.NETWORK_TIMEOUT,
            diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
            diag_may_have_executed=True,
            capabilities=AdapterCapabilities(supports_outcome_lookup=False),
        ),
        RecoveryAction.RECONCILE,
    )
    assert rec_no_cap.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "CAPABILITY_OUTCOME_LOOKUP_UNSUPPORTED" for r in rec_no_cap.reasons)

    # COMPENSATE fails closed (no compensation capability in AdapterCapabilities) and records
    # mandatory human approval reason.
    comp = _eval(_bundle(), RecoveryAction.COMPENSATE)
    assert comp.eligibility is RecoveryEligibility.INELIGIBLE
    assert comp.adapter_capabilities.supports_compensation is False
    codes = {r.code for r in comp.reasons}
    assert "COMPENSATE_ALWAYS_REQUIRES_APPROVAL" in codes
    assert "CAPABILITY_COMPENSATION_UNSUPPORTED" in codes

    # WAIT and ESCALATE.
    wait_res = _eval(_bundle(), RecoveryAction.WAIT)
    assert wait_res.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE
    esc_res = _eval(_bundle(), RecoveryAction.ESCALATE)
    assert esc_res.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE

    # NO_ACTION valid on clean confirmed failure or clean SUCCEEDED.
    no_act_ok = _eval(_bundle(), RecoveryAction.NO_ACTION)
    assert no_act_ok.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE

    # NO_ACTION prohibited on ambiguous/incomplete evidence.
    no_act_bad = _eval(
        _bundle(
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
            diag_category=FailureCategory.NETWORK_TIMEOUT,
            diag_certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
            diag_may_have_executed=True,
        ),
        RecoveryAction.NO_ACTION,
    )
    assert no_act_bad.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "NO_ACTION_UNSAFE_OR_INCOMPLETE_EVIDENCE" for r in no_act_bad.reasons)


def test_deterministic_evaluation_and_no_sensitive_data_leaked() -> None:
    b = _bundle()
    r1 = _eval(b, RecoveryAction.RETRY)
    r2 = _eval(b, RecoveryAction.RETRY)
    assert r1 == r2
    blob = r1.model_dump_json()
    for secret in ("NEVER_LEAK", "NEVER_LEAK_CTX", "caller_idem_secret", "ag_exec_INTERNAL_SECRET"):
        assert secret not in blob


@pytest.mark.parametrize("strategy", list(RecoveryAction))
def test_all_strategies_fail_closed_on_policy_deny(strategy: RecoveryAction) -> None:
    res = _eval(
        _bundle(policy_snapshot=_snapshot(PolicyEffect.DENY, reason_code="MATCHED_DENY_POLICY")),
        strategy,
    )
    assert res.eligibility is RecoveryEligibility.INELIGIBLE
    assert res.policy_authorization is PolicyAuthorizationStatus.DENY


def test_c01_stale_reconciliation_absent_and_legacy_event_fail_closed() -> None:
    """C-01: ABSENT bound to Attempt #1 or legacy unscoped event cannot authorize Attempt #3."""
    from app.modules.recovery.snapshots import select_proposed_recovery_action

    # Build a 2-attempt execution where ABSENT was recorded strictly for Attempt #1,
    # and Attempt #2 ended TIMEOUT without reconciliation.
    b = _bundle(
        exec_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        attempt_statuses=(ExecutionAttemptStatus.TIMEOUT, ExecutionAttemptStatus.TIMEOUT),
        audit_types=("execution.outcome_unknown",),
        diag_category=FailureCategory.NETWORK_TIMEOUT,
        diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
        diag_may_have_executed=True,
    )
    agent, action, execution, attempts, audits, _risk, diagnosis, caps = b
    att1, _att2 = attempts
    stale_absent = AuditEvent(
        id=uuid4(),
        action_id=action.id,
        execution_id=execution.id,
        agent_id=agent.id,
        event_type="execution.reconciliation_absent",
        actor_type=AuditActorType.SYSTEM.value,
        actor_id="reconciliation-service",
        description="stale absent for attempt 1",
        event_data={"reconciled_attempt_id": str(att1.id), "reconciled_attempt_number": 1},
        correlation_id="corr_rec_unit",
        created_at=_now() + timedelta(seconds=5),
    )
    audits.append(stale_absent)

    res_stale = _eval(b, RecoveryAction.RETRY)
    assert res_stale.eligibility is RecoveryEligibility.INELIGIBLE
    assert (
        select_proposed_recovery_action(
            execution=execution,
            attempts=attempts,
            audit_events=audits,
            diagnosis=diagnosis,
            capabilities=caps,
            max_retry_attempts=3,
        )
        is RecoveryAction.RECONCILE
    )

    # Legacy unscoped ABSENT event lacking reconciled_attempt_id also fails closed.
    b_legacy = _bundle(
        exec_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        attempt_statuses=(ExecutionAttemptStatus.TIMEOUT,),
        audit_types=("execution.outcome_unknown",),
        diag_category=FailureCategory.NETWORK_TIMEOUT,
        diag_certainty=FailureCertainty.POTENTIALLY_EXECUTED,
        diag_may_have_executed=True,
    )
    l_agent, l_action, l_exec, _l_att, l_audits, _l_risk, _l_diag, _l_caps = b_legacy
    l_audits.append(
        AuditEvent(
            id=uuid4(),
            action_id=l_action.id,
            execution_id=l_exec.id,
            agent_id=l_agent.id,
            event_type="execution.reconciliation_absent",
            actor_type=AuditActorType.SYSTEM.value,
            actor_id="legacy",
            description="legacy unscoped absent",
            event_data={},
            correlation_id="corr_rec_unit",
            created_at=_now() + timedelta(seconds=5),
        )
    )
    res_legacy = _eval(b_legacy, RecoveryAction.RETRY)
    assert res_legacy.eligibility is RecoveryEligibility.INELIGIBLE


def test_m04_stale_reconciled_failed_does_not_mask_newer_ambiguous_attempt() -> None:
    """M-04: reconciled_failed on Attempt #1 cannot exonerate unreconciled Attempt #2 TIMEOUT."""
    from app.modules.diagnosis.classifier import FailureClassifier
    from app.modules.diagnosis.evidence import FailureEvidenceCollector

    b = _bundle(
        exec_status=ExecutionState.FAILED,
        action_status=ActionState.FAILED,
        attempt_statuses=(
            ExecutionAttemptStatus.TIMEOUT,
            ExecutionAttemptStatus.TIMEOUT,
            ExecutionAttemptStatus.FAILED,
        ),
        audit_types=("execution.outcome_unknown",),
        diag_category=FailureCategory.VALIDATION_FAILURE,
        diag_certainty=FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
        diag_may_have_executed=False,
    )
    agent, action, execution, attempts, audits, _risk, _diag, _caps = b
    att1 = attempts[0]
    audits.append(
        AuditEvent(
            id=uuid4(),
            action_id=action.id,
            execution_id=execution.id,
            agent_id=agent.id,
            event_type="execution.reconciled_failed",
            actor_type=AuditActorType.SYSTEM.value,
            actor_id="reconciliation-service",
            description="attempt 1 reconciled failed",
            event_data={"reconciled_attempt_id": str(att1.id), "reconciled_attempt_number": 1},
            correlation_id="corr_rec_unit",
            created_at=_now() + timedelta(seconds=5),
        )
    )

    evidence = FailureEvidenceCollector().collect(
        action=action,
        execution=execution,
        attempts=attempts,
        audit_events=audits,
    )
    assert evidence.prior_attempts[0].reconciled_failed is True
    assert evidence.prior_attempts[1].reconciled_failed is False
    classification = FailureClassifier().classify(evidence)
    assert classification.certainty is not FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
    assert classification.may_have_executed is True

    res = _eval(b, RecoveryAction.RETRY, max_retry_attempts=4)
    assert res.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "RETRY_BLOCKED_BY_PRIOR_AMBIGUOUS_ATTEMPT" for r in res.reasons)
