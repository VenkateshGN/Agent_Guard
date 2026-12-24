"""Unit tests for Week 5 Step 5E RecoveryDecisionService, snapshots, and lifecycle."""

from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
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
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.exceptions import ConflictError
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.recovery_decision import RecoveryDecision
from app.db.models.risk_assessment import RiskAssessment
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    MockExecutionAdapter,
    ReconciliationOutcome,
)
from app.modules.execution.schemas import ReconciliationResponse
from app.modules.recovery import (
    RecoveryDecisionService,
    validate_eligibility_snapshot,
)


def _now() -> datetime:
    return datetime(2026, 12, 24, 16, 0, 0, tzinfo=UTC)


def _settings(*, backoff: float = 1.0, max_attempts: int = 3) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        recovery_max_retry_attempts=max_attempts,
        recovery_retry_backoff_seconds=backoff,
    )


def _snapshot(effect: PolicyEffect = PolicyEffect.ALLOW) -> dict:
    return {
        "snapshot_version": 1,
        "final_effect": effect.value,
        "reason_code": f"MATCHED_{effect.value}_POLICY",
        "winning_policy_id": "pol-1",
        "winning_policy_version": 1,
        "effective_max_risk_score_for_auto_approve": 49,
        "effective_approval_timeout_minutes": None,
        "approval_reason": None,
        "approval_timeout_policy_id": None,
        "evaluated_policy_count": 1,
        "policies": [
            {
                "policy_id": "pol-1",
                "name": "Policy",
                "version": 1,
                "priority": 10,
                "action_type": "inventory.update",
                "effect": effect.value,
                "rules_sha256": "abc",
                "matched": True,
                "reason_code": "MATCHED",
                "reason": "matched",
                "details": {},
            }
        ],
    }


def _make_state(
    *,
    action_type: str = "inventory.update",
    effect: PolicyEffect = PolicyEffect.ALLOW,
    risk_score: int = 10,
    risk_level: RiskLevel = RiskLevel.LOW,
    exec_status: ExecutionState = ExecutionState.FAILED,
    action_status: ActionState = ActionState.FAILED,
    attempt_status: ExecutionAttemptStatus = ExecutionAttemptStatus.FAILED,
    error_type: str = "VALIDATION_ERROR",
    audit_types: tuple[str, ...] = ("execution.failed",),
    decision_status: RecoveryDecisionStatus = RecoveryDecisionStatus.PENDING,
    decision_action: RecoveryAction = RecoveryAction.RETRY,
    earliest_retry_offset_seconds: float = -5.0,
    max_total_attempts: int = 3,
):
    ts = _now()
    agent = Agent(
        id=uuid4(),
        name="svc-unit-agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    action = ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type=action_type,
        name="Unit action",
        requested_payload={"order_id": "ord_1"},
        context={},
        idempotency_key="caller_secret_key",
        status=action_status.value,
        policy_snapshot=_snapshot(effect),
        correlation_id="corr_svc_unit",
        created_at=ts,
        updated_at=ts,
    )
    execution = Execution(
        id=uuid4(),
        action_id=action.id,
        status=exec_status.value,
        idempotency_key="ag_exec_unit_internal",
        started_at=ts - timedelta(seconds=20),
        completed_at=(
            ts - timedelta(seconds=10)
            if exec_status in (ExecutionState.SUCCEEDED, ExecutionState.FAILED)
            else None
        ),
        result={},
        error={},
        created_at=ts,
        updated_at=ts,
    )
    attempt = ExecutionAttempt(
        id=uuid4(),
        execution_id=execution.id,
        attempt_number=1,
        status=attempt_status.value,
        started_at=ts - timedelta(seconds=20),
        completed_at=ts - timedelta(seconds=10),
        error_type=error_type,
        created_at=ts,
    )
    risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=risk_score,
        risk_level=risk_level.value,
        reason="unit risk",
        factors={},
        created_at=ts,
    )
    audits = [
        AuditEvent(
            id=uuid4(),
            action_id=action.id,
            execution_id=execution.id,
            agent_id=agent.id,
            event_type=t,
            actor_type=AuditActorType.SYSTEM.value,
            actor_id="seed",
            description=t,
            event_data={},
            correlation_id=action.correlation_id,
            created_at=ts - timedelta(seconds=5) + timedelta(seconds=idx),
        )
        for idx, t in enumerate(audit_types)
    ]
    decision = RecoveryDecision(
        id=uuid4(),
        execution_id=execution.id,
        execution_attempt_id=attempt.id,
        recovery_action=decision_action.value,
        reason="unit reason",
        details={
            "snapshot_version": 1,
            "diagnosis_category": "VALIDATION_FAILURE",
            "diagnosis_certainty": "CONFIRMED_NO_SIDE_EFFECT",
            "max_total_attempts": max_total_attempts,
            "earliest_retry_at": (
                datetime.now(UTC) + timedelta(seconds=earliest_retry_offset_seconds)
            ).isoformat(),
            "required_adapter_capabilities": ["supports_retry_after_failed"],
            "verified_adapter_capabilities": ["supports_retry_after_failed"],
            "eligibility_reason_codes": ["RETRY_ELIGIBLE_CONFIRMED_FAILED"],
        },
        status=decision_status.value,
        decided_by="recovery-engine" if decision_status != RecoveryDecisionStatus.PENDING else None,
        decided_at=ts if decision_status != RecoveryDecisionStatus.PENDING else None,
        created_at=ts,
        updated_at=ts,
    )
    return agent, action, execution, attempt, risk, audits, decision


def _build_service(
    state,
    *,
    adapter: MockExecutionAdapter | None = None,
    recon_mock: MagicMock | None = None,
    backoff: float = 1.0,
    max_attempts: int = 3,
):
    agent, action, execution, attempt, risk, audits, decision = state
    repo = MagicMock()
    repo.get_execution_action_id.return_value = action.id
    repo.get_decision_parent_ids.return_value = (action.id, execution.id)
    repo.lock_action_for_update.return_value = action
    repo.lock_execution_for_update.return_value = execution
    repo.lock_attempts_for_update.return_value = [attempt]
    repo.lock_attempt_for_update.return_value = attempt
    repo.lock_decision_for_update.return_value = decision
    repo.get_agent.return_value = agent
    repo.get_latest_risk_assessment.return_value = risk
    repo.list_audit_events_for_execution.return_value = audits
    # Also wire DiagnosisRepository inside FailureDiagnosisService.
    diag_repo = MagicMock()
    diag_repo.get_execution_and_action_for_agent.return_value = (execution, action)
    diag_repo.get_execution_and_action.return_value = (execution, action)
    diag_repo.list_attempts_for_execution.return_value = [attempt]
    diag_repo.list_audit_events_for_execution.return_value = audits
    from app.modules.diagnosis.service import FailureDiagnosisService

    diag_svc = FailureDiagnosisService(repository=diag_repo, settings=_settings())

    mock_adapter = adapter or MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update", "payment.refund"}),
        capabilities=AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=True,
            supports_retry_after_failed=True,
        ),
    )
    registry = AdapterRegistry(adapters=(mock_adapter,))
    audit_repo = MagicMock()
    svc = RecoveryDecisionService(
        repository=repo,
        audit_repo=audit_repo,
        diagnosis_service=diag_svc,
        reconciliation_service=recon_mock,
        adapter_registry=registry,
        settings=_settings(backoff=backoff, max_attempts=max_attempts),
    )
    return svc, repo, audit_repo, mock_adapter


def test_create_decision_auto_approved_and_pending_and_no_action_and_ineligible() -> None:
    session = MagicMock()

    # 1. Auto-approved RETRY (nonfinancial, LOW risk, ALLOW, confirmed FAILED).
    st_auto = _make_state()
    svc_auto, repo_auto, audit_auto, _ = _build_service(st_auto)
    res_auto = svc_auto.create_decision(session, agent=st_auto[0], execution_id=st_auto[2].id)
    assert res_auto.recovery_action is RecoveryAction.RETRY
    assert res_auto.status is RecoveryDecisionStatus.APPROVED
    assert res_auto.decided_by == "recovery-engine"
    assert res_auto.decided_at == res_auto.created_at
    # Execution / ActionRequest unchanged by decision creation.
    assert st_auto[2].status == ExecutionState.FAILED.value
    assert st_auto[1].status == ActionState.FAILED.value
    ev_types = [call.kwargs["event_type"] for call in audit_auto.append.call_args_list]
    assert "recovery.decision_created" in ev_types
    assert "recovery.decision_auto_approved" in ev_types
    added = repo_auto.add_decision.call_args.args[1]
    assert validate_eligibility_snapshot(added.details)[0] is True

    # 2. Financial action -> PENDING.
    st_fin = _make_state(action_type="payment.refund")
    svc_fin, _, audit_fin, _ = _build_service(st_fin)
    res_fin = svc_fin.create_decision(session, agent=st_fin[0], execution_id=st_fin[2].id)
    assert res_fin.status is RecoveryDecisionStatus.PENDING
    assert res_fin.decided_by is None
    assert res_fin.decided_at is None
    assert [c.kwargs["event_type"] for c in audit_fin.append.call_args_list] == [
        "recovery.decision_created"
    ]

    # 3. Clean SUCCEEDED -> NO_ACTION inserted directly as EXECUTED.
    st_ok = _make_state(
        exec_status=ExecutionState.SUCCEEDED,
        action_status=ActionState.COMPLETED,
        attempt_status=ExecutionAttemptStatus.SUCCEEDED,
        audit_types=("execution.succeeded",),
    )
    svc_ok, _, audit_ok, _ = _build_service(st_ok)
    res_ok = svc_ok.create_decision(session, agent=st_ok[0], execution_id=st_ok[2].id)
    assert res_ok.recovery_action is RecoveryAction.NO_ACTION
    assert res_ok.status is RecoveryDecisionStatus.EXECUTED
    assert "recovery.decision_executed" in [
        c.kwargs["event_type"] for c in audit_ok.append.call_args_list
    ]

    # 4. Ineligible strategy (policy DENY) -> ConflictError, nothing inserted.
    st_deny = _make_state(effect=PolicyEffect.DENY)
    svc_deny, repo_deny, _, _ = _build_service(st_deny)
    with pytest.raises(ConflictError) as exc_info:
        svc_deny.create_decision(session, agent=st_deny[0], execution_id=st_deny[2].id)
    assert exc_info.value.code == "RECOVERY_STRATEGY_INELIGIBLE"
    repo_deny.add_decision.assert_not_called()

    # 5. COMPENSATE rejected as ineligible.
    st_comp = _make_state()
    svc_comp, repo_comp, _, _ = _build_service(st_comp)
    with pytest.raises(ConflictError) as exc_comp:
        svc_comp.create_decision(
            session,
            agent=st_comp[0],
            execution_id=st_comp[2].id,
            requested_action=RecoveryAction.COMPENSATE,
        )
    assert exc_comp.value.code == "RECOVERY_STRATEGY_INELIGIBLE"
    repo_comp.add_decision.assert_not_called()


def test_approve_deny_cancel_and_immutable_details() -> None:
    session = MagicMock()
    rev = AuthenticatedReviewer(reviewer_id="alice")
    st = _make_state(decision_status=RecoveryDecisionStatus.PENDING)
    original_details = deepcopy(st[6].details)
    svc, _, audit_repo, _ = _build_service(st)

    approved = svc.approve_decision(session, reviewer=rev, decision_id=st[6].id)
    assert approved.status is RecoveryDecisionStatus.APPROVED
    assert approved.decided_by == "alice"
    assert st[6].details == original_details

    # Duplicate approval rejected.
    with pytest.raises(ConflictError):
        svc.approve_decision(session, reviewer=rev, decision_id=st[6].id)
    # Deny after APPROVED rejected.
    with pytest.raises(ConflictError):
        svc.deny_decision(session, reviewer=rev, decision_id=st[6].id)
    # Cancel APPROVED -> CANCELLED.
    cancelled = svc.cancel_decision(session, reviewer=rev, decision_id=st[6].id)
    assert cancelled.status is RecoveryDecisionStatus.CANCELLED
    assert st[6].details == original_details
    # Terminal mutations rejected.
    with pytest.raises(ConflictError):
        svc.cancel_decision(session, reviewer=rev, decision_id=st[6].id)
    assert [c.kwargs["event_type"] for c in audit_repo.append.call_args_list] == [
        "recovery.decision_approved",
        "recovery.decision_cancelled",
    ]


def test_retry_backoff_and_authorization_and_non_retryable_strategies() -> None:
    session = MagicMock()
    rev = AuthenticatedReviewer(reviewer_id="ops-1")

    # Backoff active -> 409 RETRY_BACKOFF_ACTIVE.
    st_wait = _make_state(
        decision_status=RecoveryDecisionStatus.APPROVED,
        earliest_retry_offset_seconds=60.0,
    )
    svc_wait, _, _, _ = _build_service(st_wait)
    with pytest.raises(ConflictError) as exc_bo:
        svc_wait.authorize_retry(session, reviewer=rev, decision_id=st_wait[6].id)
    assert exc_bo.value.code == "RETRY_BACKOFF_ACTIVE"

    # Invalid snapshot -> 409 INVALID_ELIGIBILITY_SNAPSHOT.
    st_bad_snap = _make_state(decision_status=RecoveryDecisionStatus.APPROVED)
    st_bad_snap[6].details = {}
    svc_bad, _, _, _ = _build_service(st_bad_snap)
    with pytest.raises(ConflictError) as exc_snap:
        svc_bad.authorize_retry(session, reviewer=rev, decision_id=st_bad_snap[6].id)
    assert exc_snap.value.code == "INVALID_ELIGIBILITY_SNAPSHOT"

    # Valid authorize_retry moves FAILED -> RECOVERY_PENDING and clears completed_at.
    st_ok = _make_state(decision_status=RecoveryDecisionStatus.APPROVED)
    svc_ok, _, _, adapter_ok = _build_service(st_ok)
    svc_ok.authorize_retry(session, reviewer=rev, decision_id=st_ok[6].id)
    assert st_ok[2].status == ExecutionState.RECOVERY_PENDING.value
    assert st_ok[2].completed_at is None
    assert st_ok[1].status == ActionState.EXECUTING.value
    assert adapter_ok.invocation_count == 0

    # WAIT / ESCALATE / COMPENSATE cannot be executed.
    for action_kind, expected_code in (
        (RecoveryAction.WAIT, "WAIT_DECISION_NOT_EXECUTABLE"),
        (RecoveryAction.ESCALATE, "ESCALATE_NO_EXTERNAL_EXECUTION"),
        (RecoveryAction.COMPENSATE, "COMPENSATION_UNSUPPORTED"),
    ):
        st_k = _make_state(
            decision_status=RecoveryDecisionStatus.APPROVED,
            decision_action=action_kind,
        )
        svc_k, _, _, _ = _build_service(st_k)
        with pytest.raises(ConflictError) as exc_k:
            svc_k.execute_decision(session, reviewer=rev, decision_id=st_k[6].id)
        assert exc_k.value.code == expected_code


def test_execute_retry_ambiguous_keeps_approved_and_reconcile_delegates() -> None:
    session = MagicMock()
    rev = AuthenticatedReviewer(reviewer_id="ops-1")

    # Retry returning TIMEOUT keeps decision APPROVED and emits recovery.execution_ambiguous.
    st_to = _make_state(decision_status=RecoveryDecisionStatus.APPROVED)
    timeout_adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update"}),
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.TIMEOUT,
            error_type="TimeoutError",
        ),
    )
    svc_to, _, audit_to, _ = _build_service(st_to, adapter=timeout_adapter)
    # Wire lock_attempt_for_update to return whichever attempt was inserted in Phase 1.
    captured: list[ExecutionAttempt] = []

    def _capture_add(_s, *, attempt, execution, action):
        captured.append(attempt)

    svc_to._repo.add_attempt_and_update.side_effect = _capture_add  # type: ignore[attr-defined]
    svc_to._repo.lock_attempt_for_update.side_effect = lambda _s, **_kw: captured[0]  # type: ignore[attr-defined]

    resp_to = svc_to.execute_decision(session, reviewer=rev, decision_id=st_to[6].id)
    assert resp_to.decision.status is RecoveryDecisionStatus.APPROVED
    assert resp_to.execution_status is ExecutionState.UNKNOWN
    assert "recovery.execution_ambiguous" in [
        c.kwargs["event_type"] for c in audit_to.append.call_args_list
    ]

    # RECONCILE delegates to Week 4 ReconciliationService; FAILED business outcome still marks
    # decision EXECUTED.
    st_rec = _make_state(
        exec_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        attempt_status=ExecutionAttemptStatus.TIMEOUT,
        error_type="TimeoutError",
        audit_types=("execution.outcome_unknown",),
        decision_status=RecoveryDecisionStatus.APPROVED,
        decision_action=RecoveryAction.RECONCILE,
    )
    recon_mock = MagicMock()
    recon_mock.reconcile_execution.return_value = ReconciliationResponse(
        execution_id=st_rec[2].id,
        action_id=st_rec[1].id,
        outcome=ReconciliationOutcome.FAILED,
        execution_status=ExecutionState.FAILED,
        action_status=ActionState.FAILED,
    )
    svc_rec, _, _, _ = _build_service(st_rec, recon_mock=recon_mock)
    resp_rec = svc_rec.execute_decision(session, reviewer=rev, decision_id=st_rec[6].id)
    assert recon_mock.reconcile_execution.call_count == 1
    assert resp_rec.decision.status is RecoveryDecisionStatus.EXECUTED
    assert resp_rec.reconciliation_outcome is ReconciliationOutcome.FAILED

    # Reconciliation backoff conflict keeps decision APPROVED.
    recon_bo = MagicMock()
    recon_bo.reconcile_execution.side_effect = ConflictError(
        "backoff", code="RECONCILIATION_BACKOFF_ACTIVE"
    )
    st_rec2 = _make_state(
        exec_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        attempt_status=ExecutionAttemptStatus.TIMEOUT,
        error_type="TimeoutError",
        audit_types=("execution.outcome_unknown",),
        decision_status=RecoveryDecisionStatus.APPROVED,
        decision_action=RecoveryAction.RECONCILE,
    )
    svc_rec2, _, _, _ = _build_service(st_rec2, recon_mock=recon_bo)
    with pytest.raises(ConflictError) as exc_rec:
        svc_rec2.execute_decision(session, reviewer=rev, decision_id=st_rec2[6].id)
    assert exc_rec.value.code == "RECONCILIATION_BACKOFF_ACTIVE"
    assert st_rec2[6].status == RecoveryDecisionStatus.APPROVED.value
