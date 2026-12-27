"""Week 5 Step 5F: End-to-end recovery reliability & failure-injection integration tests.

Exercises Scenarios A–J against live PostgreSQL 16 with deterministic fault injection,
separate database sessions, and synchronization barriers (zero arbitrary sleeps).
"""

from __future__ import annotations

import threading
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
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
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    PolicyStatus,
    RecoveryAction,
    RecoveryDecisionStatus,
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
from app.main import create_app
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.diagnosis import (
    FailureCategory,
    FailureCertainty,
    FailureDiagnosisService,
)
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    ReconciliationOutcome,
)
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector
from app.modules.execution.service import ExecutionService
from app.modules.execution.verification import OutcomeVerificationService
from app.modules.recovery import (
    RecoveryDecisionService,
    RecoveryEligibility,
    RecoveryPolicyEvaluator,
)
from tests.integration.failure_injection import (
    FaultInjectingAdapter,
    FaultScriptStep,
    assert_recovery_invariants,
)

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_step5f_e2e_key_0123456789ABCDEFGH"
_REV = AuthenticatedReviewer(reviewer_id="ops-5f")
_REV_HEADERS = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "ops-5f"}


def _settings(**overrides) -> Settings:
    base = get_settings()
    defaults = {
        "database_url": base.database_url,
        "api_key_pepper": base.api_key_pepper,
        "reviewer_api_key": SecretStr(_REVIEWER_KEY),
        "execution_timeout_seconds": 10.0,
        "stale_attempt_grace_seconds": 30.0,
        "reconciliation_timeout_seconds": 10.0,
        "stale_reconciliation_grace_seconds": 30.0,
        "reconciliation_backoff_seconds": 1.0,
        "reconciliation_max_attempts": 3,
        "recovery_max_retry_attempts": 3,
        "recovery_retry_backoff_seconds": 1.0,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _cleanup(agent_ids: list[UUID], policy_ids: list[UUID]) -> None:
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


def _provision_agent_and_policy(
    session: Session,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    action_type: str = "inventory.update",
    effect: PolicyEffect = PolicyEffect.ALLOW,
) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = Agent(
        name=f"e2e5f-{uuid4().hex[:8]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)
    session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name="key-5f",
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        )
    )
    policy = Policy(
        name=f"pol-5f-{uuid4().hex[:8]}",
        description="Step 5F test policy",
        version=1,
        action_type=action_type,
        effect=effect.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"schema_version": 1},
    )
    session.add(policy)
    session.flush()
    policy_ids.append(policy.id)
    session.add(
        AgentPermission(agent_id=agent.id, policy_id=policy.id, is_active=True, granted_by="e2e5f")
    )
    session.commit()
    return agent, gen.raw_key


def _submit_and_approve(
    client: TestClient,
    *,
    raw_key: str,
    action_type: str,
    payload: dict,
    idem_key: str,
) -> tuple[UUID, dict]:
    hdr = {"Authorization": f"Bearer {raw_key}", "Idempotency-Key": idem_key}
    r_sub = client.post(
        "/api/v1/actions",
        headers=hdr,
        json={
            "action_type": action_type,
            "name": "Step 5F action",
            "requested_payload": payload,
            "context": {"request_source": "e2e5f"},
        },
    )
    assert r_sub.status_code == 201
    action_id = UUID(r_sub.json()["id"])
    r_eval = client.post(
        f"/api/v1/actions/{action_id}/evaluate",
        headers={"Authorization": f"Bearer {raw_key}"},
    )
    assert r_eval.status_code == 200
    eval_body = r_eval.json()
    if eval_body["status"] == ActionState.AWAITING_APPROVAL.value:
        approval_id = eval_body["approval"]["id"]
        r_app = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            headers=_REV_HEADERS,
            json={"comment": "approved for 5F"},
        )
        assert r_app.status_code == 200
    return action_id, eval_body


def _backdate_retry_window(session: Session, decision_id: UUID) -> None:
    row = session.get(RecoveryDecision, decision_id)
    assert row is not None
    updated = deepcopy(row.details)
    updated["earliest_retry_at"] = (utc_now() - timedelta(seconds=5)).isoformat()
    session.execute(
        update(RecoveryDecision).where(RecoveryDecision.id == decision_id).values(details=updated)
    )
    session.commit()


def _wire_app_adapter(
    monkeypatch: pytest.MonkeyPatch,
    adapter: FaultInjectingAdapter,
    settings: Settings,
) -> tuple[
    ExecutionService,
    OutcomeVerificationService,
    ReconciliationService,
    StaleAttemptDetector,
    RecoveryDecisionService,
]:
    registry = AdapterRegistry(adapters=(adapter,))
    exec_svc = ExecutionService(adapter_registry=registry, settings=settings)
    ver_svc = OutcomeVerificationService(adapter_registry=registry, settings=settings)
    recon_svc = ReconciliationService(adapter_registry=registry, settings=settings)
    stale_svc = StaleAttemptDetector(settings=settings)
    rec_svc = RecoveryDecisionService(
        adapter_registry=registry,
        reconciliation_service=recon_svc,
        settings=settings,
    )
    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.execution.router._execution_service", exec_svc)
    monkeypatch.setattr("app.modules.execution.router._verification_service", ver_svc)
    monkeypatch.setattr("app.modules.execution.router._reconciliation_service", recon_svc)
    monkeypatch.setattr("app.modules.execution.router._stale_detector", stale_svc)
    monkeypatch.setattr("app.modules.recovery.router._recovery_service", rec_svc)
    return exec_svc, ver_svc, recon_svc, stale_svc, rec_svc


@pytest.fixture
def env5f() -> Generator[tuple[list[UUID], list[UUID]], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")
    agent_ids: list[UUID] = []
    policy_ids: list[UUID] = []
    try:
        yield agent_ids, policy_ids
    finally:
        _cleanup(agent_ids, policy_ids)


def test_scenario_a_normal_success_and_verification(
    env5f: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario A: full happy-path lifecycle with independent outcome verification."""
    agent_ids, policy_ids = env5f
    adapter = FaultInjectingAdapter(
        execute_steps=[
            FaultScriptStep(
                kind="SUCCEEDED",
                external_reference="ref_happy_1",
                result_summary={"status": "refunded"},
            )
        ]
    )
    settings = _settings()
    _wire_app_adapter(monkeypatch, adapter, settings)

    with get_session_factory()() as s:
        _, raw_key = _provision_agent_and_policy(
            s, agent_ids, policy_ids, action_type="payment.refund", effect=PolicyEffect.ALLOW
        )

    app = create_app()
    with TestClient(app) as client:
        action_id, _ = _submit_and_approve(
            client,
            raw_key=raw_key,
            action_type="payment.refund",
            payload={"order_id": "ord_happy", "amount": 50, "currency": "USD"},
            idem_key=f"idem-a-{uuid4().hex}",
        )
        r_exec = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        assert r_exec.status_code == 200
        exec_id = UUID(r_exec.json()["id"])
        assert r_exec.json()["status"] == ExecutionState.SUCCEEDED.value

        r_ver = client.post(f"/api/v1/executions/{exec_id}/verify", headers=_REV_HEADERS)
        assert r_ver.status_code == 200
        assert r_ver.json()["outcome"] == "VERIFIED"

    assert adapter.execute_calls == 1
    assert adapter.side_effect_count == 1
    with get_session_factory()() as s:
        ex = assert_recovery_invariants(s, action_id=action_id)
        assert ex.verified_at is not None
        assert s.get(ActionRequest, action_id).status == ActionState.COMPLETED.value
        assert (
            s.execute(select(RecoveryDecision).where(RecoveryDecision.execution_id == ex.id))
            .scalars()
            .all()
            == []
        )


def test_scenario_b_accepted_then_timeout_reconciled_succeeded(
    env5f: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario B: provider commits refund, response times out, reconciliation confirms success."""
    agent_ids, policy_ids = env5f
    adapter = FaultInjectingAdapter(
        execute_steps=[FaultScriptStep(kind="ACCEPTED_THEN_TIMEOUT")],
    )
    settings = _settings()
    _wire_app_adapter(monkeypatch, adapter, settings)

    with get_session_factory()() as s:
        agent, raw_key = _provision_agent_and_policy(
            s, agent_ids, policy_ids, action_type="payment.refund", effect=PolicyEffect.ALLOW
        )

    app = create_app()
    with TestClient(app) as client:
        action_id, _ = _submit_and_approve(
            client,
            raw_key=raw_key,
            action_type="payment.refund",
            payload={"order_id": "ord_b", "amount": 75, "currency": "USD"},
            idem_key=f"idem-b-{uuid4().hex}",
        )
        r_exec = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        assert r_exec.status_code == 200
        exec_id = UUID(r_exec.json()["id"])
        assert r_exec.json()["status"] == ExecutionState.UNKNOWN.value

        r_diag = client.get(
            f"/api/v1/executions/{exec_id}/diagnosis",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        assert r_diag.status_code == 200
        assert r_diag.json()["category"] == FailureCategory.NETWORK_TIMEOUT.value
        assert r_diag.json()["certainty"] == FailureCertainty.POTENTIALLY_EXECUTED.value
        assert r_diag.json()["may_have_executed"] is True

        # Unsafe RETRY request MUST be rejected.
        r_bad_retry = client.post(
            f"/api/v1/executions/{exec_id}/recovery-decisions",
            headers={"Authorization": f"Bearer {raw_key}"},
            json={"recovery_action": "RETRY"},
        )
        assert r_bad_retry.status_code == 409

        # Reconciliation confirms SUCCEEDED with exactly one side effect.
        r_rec = client.post(f"/api/v1/executions/{exec_id}/reconcile", headers=_REV_HEADERS)
        assert r_rec.status_code == 200
        assert r_rec.json()["outcome"] == ReconciliationOutcome.SUCCEEDED.value
        assert r_rec.json()["execution_status"] == ExecutionState.SUCCEEDED.value

    assert adapter.execute_calls == 1
    assert adapter.side_effect_count == 1
    with get_session_factory()() as s:
        assert_recovery_invariants(s, action_id=action_id)
        assert s.get(ActionRequest, action_id).status == ActionState.COMPLETED.value


def test_scenario_c_timeout_authoritative_absent_then_retry_succeeds(
    env5f: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario C: timeout -> authoritative ABSENT -> approved RETRY -> Attempt 2 succeeds once."""
    agent_ids, policy_ids = env5f
    adapter = FaultInjectingAdapter(
        execute_steps=[
            FaultScriptStep(kind="TIMEOUT"),
            FaultScriptStep(kind="SUCCEEDED", external_reference="fi_c_ok"),
        ],
        reconcile_outcomes=[ReconciliationOutcome.ABSENT],
    )
    settings = _settings()
    _wire_app_adapter(monkeypatch, adapter, settings)

    with get_session_factory()() as s:
        _, raw_key = _provision_agent_and_policy(
            s, agent_ids, policy_ids, action_type="inventory.update", effect=PolicyEffect.ALLOW
        )

    app = create_app()
    with TestClient(app) as client:
        action_id, _ = _submit_and_approve(
            client,
            raw_key=raw_key,
            action_type="inventory.update",
            payload={"sku": "sku-1", "delta": -1},
            idem_key=f"idem-c-{uuid4().hex}",
        )
        r_exec = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        exec_id = UUID(r_exec.json()["id"])
        assert r_exec.json()["status"] == ExecutionState.UNKNOWN.value

        r_rec = client.post(f"/api/v1/executions/{exec_id}/reconcile", headers=_REV_HEADERS)
        assert r_rec.status_code == 200
        assert r_rec.json()["outcome"] == ReconciliationOutcome.ABSENT.value
        assert r_rec.json()["execution_status"] == ExecutionState.UNKNOWN.value

        r_dec = client.post(
            f"/api/v1/executions/{exec_id}/recovery-decisions",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        assert r_dec.status_code == 201
        dec_id = UUID(r_dec.json()["id"])
        assert r_dec.json()["recovery_action"] == RecoveryAction.RETRY.value
        assert r_dec.json()["status"] == RecoveryDecisionStatus.APPROVED.value

        with get_session_factory()() as s:
            _backdate_retry_window(s, dec_id)

        r_run = client.post(f"/api/v1/recovery-decisions/{dec_id}/execute", headers=_REV_HEADERS)
        assert r_run.status_code == 200
        assert r_run.json()["decision"]["status"] == RecoveryDecisionStatus.EXECUTED.value
        assert r_run.json()["execution_status"] == ExecutionState.SUCCEEDED.value
        assert r_run.json()["attempt_number"] == 2

    assert adapter.execute_calls == 2
    assert adapter.side_effect_count == 1
    assert len(set(adapter.recorded_keys)) == 1
    with get_session_factory()() as s:
        assert_recovery_invariants(
            s, action_id=action_id, max_total_attempts=3, expected_key=adapter.recorded_keys[0]
        )


def test_scenario_d_and_e_simulated_crash_after_phase1_and_after_provider(
    env5f: tuple[list[UUID], list[UUID]],
) -> None:
    """Scenarios D & E: simulated crash before/after provider commit recovered safely on restart."""
    agent_ids, policy_ids = env5f
    settings = _settings()

    with get_session_factory()() as s:
        agent, _ = _provision_agent_and_policy(
            s, agent_ids, policy_ids, action_type="inventory.update", effect=PolicyEffect.ALLOW
        )
        now = utc_now()

        def _seed_crashed_recovery(label: str) -> tuple[UUID, UUID, UUID, str]:
            action = ActionRequest(
                agent_id=agent.id,
                action_type="inventory.update",
                name=f"crash-{label}",
                requested_payload={"sku": label},
                context={},
                idempotency_key=f"caller-{label}-{uuid4().hex}",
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
                correlation_id=f"corr-{label}-{uuid4().hex[:8]}",
            )
            s.add(action)
            s.flush()
            exec_key = f"ag_exec_{uuid4().hex}"
            ex = Execution(
                action_id=action.id,
                status=ExecutionState.EXECUTING.value,
                idempotency_key=exec_key,
                started_at=now - timedelta(minutes=5),
            )
            s.add(ex)
            s.flush()
            a1 = ExecutionAttempt(
                execution_id=ex.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.FAILED.value,
                started_at=now - timedelta(minutes=5),
                completed_at=now - timedelta(minutes=4),
                error_type="VALIDATION_ERROR",
            )
            s.add(a1)
            s.flush()
            dec = RecoveryDecision(
                id=uuid4(),
                execution_id=ex.id,
                execution_attempt_id=a1.id,
                recovery_action=RecoveryAction.RETRY.value,
                reason="crash recovery retry",
                details={
                    "snapshot_version": 1,
                    "max_total_attempts": 3,
                    "earliest_retry_at": (now - timedelta(minutes=3)).isoformat(),
                    "required_adapter_capabilities": ["supports_retry_after_failed"],
                    "verified_adapter_capabilities": ["supports_retry_after_failed"],
                },
                status=RecoveryDecisionStatus.APPROVED.value,
                decided_by="recovery-engine",
                decided_at=now - timedelta(minutes=3),
                created_at=now - timedelta(minutes=3),
                updated_at=now - timedelta(minutes=3),
            )
            s.add(dec)
            s.flush()
            a2 = ExecutionAttempt(
                execution_id=ex.id,
                attempt_number=2,
                status=ExecutionAttemptStatus.STARTED.value,
                started_at=now - timedelta(minutes=2),
                completed_at=None,
                request_metadata={"recovery_decision_id": str(dec.id)},
            )
            s.add(a2)
            s.commit()
            return action.id, ex.id, dec.id, exec_key

        act_d, ex_d, dec_d, key_d = _seed_crashed_recovery("phase1")
        act_e, ex_e, dec_e, key_e = _seed_crashed_recovery("post-provider")

    # Scenario D: crash before provider invocation (no side effect in provider ledger).
    adapter_d = FaultInjectingAdapter()
    stale_svc = StaleAttemptDetector(settings=settings)
    recon_d = ReconciliationService(
        adapter_registry=AdapterRegistry(adapters=(adapter_d,)), settings=settings
    )
    with get_session_factory()() as s:
        assert stale_svc.sweep_stale(s).marked_unknown_count >= 1
    with get_session_factory()() as s:
        res_d = recon_d.reconcile_execution(s, execution_id=ex_d)
        assert res_d.outcome is ReconciliationOutcome.ABSENT
    with get_session_factory()() as s:
        ex_d_row = assert_recovery_invariants(s, action_id=act_d, expected_key=key_d)
        assert ex_d_row.status == ExecutionState.UNKNOWN.value
        assert ex_d_row.completed_at is None
        attempts_d = (
            s.execute(
                select(ExecutionAttempt)
                .where(ExecutionAttempt.execution_id == ex_d)
                .order_by(ExecutionAttempt.attempt_number)
            )
            .scalars()
            .all()
        )
        assert len(attempts_d) == 2
        assert attempts_d[-1].status == ExecutionAttemptStatus.UNKNOWN.value
        dec_d_row = s.get(RecoveryDecision, dec_d)
        assert dec_d_row is not None
        assert dec_d_row.status == RecoveryDecisionStatus.CANCELLED.value
        cancel_evs = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == ex_d,
                    AuditEvent.event_type == "recovery.decision_cancelled",
                )
            )
            .scalars()
            .all()
        )
        assert len(cancel_evs) == 1
        assert cancel_evs[0].event_data["reason_codes"] == ["RECONCILE_ABSENT"]
        assert adapter_d.execute_calls == 0
        assert adapter_d.side_effect_count == 0

    # H-02: cancelled decision D1 cannot execute again, while a fresh decision D2 can be created.
    rec_d = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(adapter_d,)),
        reconciliation_service=recon_d,
        settings=settings,
    )
    with get_session_factory()() as s, pytest.raises(ConflictError):
        rec_d.execute_decision(s, reviewer=_REV, decision_id=dec_d)
    with get_session_factory()() as s:
        act_d_row = s.get(ActionRequest, act_d)
        assert act_d_row is not None
        agent_d = s.get(Agent, act_d_row.agent_id)
        assert agent_d is not None
        d2 = rec_d.create_decision(
            s,
            agent=agent_d,
            execution_id=ex_d,
            requested_action=RecoveryAction.RETRY,
        )
        assert d2.id != dec_d
        assert d2.recovery_action is RecoveryAction.RETRY
        assert adapter_d.execute_calls == 0
        assert adapter_d.side_effect_count == 0

    # Scenario E: provider committed side effect, crash before Phase 3.
    adapter_e = FaultInjectingAdapter()
    adapter_e.record_external_side_effect(key_e)
    recon_e = ReconciliationService(
        adapter_registry=AdapterRegistry(adapters=(adapter_e,)), settings=settings
    )
    with get_session_factory()() as s:
        res_e = recon_e.reconcile_execution(s, execution_id=ex_e)
        assert res_e.outcome is ReconciliationOutcome.SUCCEEDED
        assert res_e.execution_status is ExecutionState.SUCCEEDED
    with get_session_factory()() as s:
        assert_recovery_invariants(s, action_id=act_e, expected_key=key_e)
        assert s.get(RecoveryDecision, dec_e).status == RecoveryDecisionStatus.EXECUTED.value
        assert adapter_e.execute_calls == 0
        assert adapter_e.side_effect_count == 1


def test_scenario_f_retry_budget_exhaustion_uses_snapshot_not_mutable_config(
    env5f: tuple[list[UUID], list[UUID]],
) -> None:
    """Scenario F: persisted snapshot max_total_attempts=2 blocks 3rd attempt even if config=10."""
    agent_ids, policy_ids = env5f
    adapter = FaultInjectingAdapter(
        execute_steps=[FaultScriptStep(kind="FAILED", error_type="VALIDATION_ERROR")]
    )
    with get_session_factory()() as s:
        agent, _ = _provision_agent_and_policy(s, agent_ids, policy_ids)
        now = utc_now()
        action = ActionRequest(
            agent_id=agent.id,
            action_type="inventory.update",
            name="budget-test",
            requested_payload={},
            context={},
            idempotency_key=f"caller-f-{uuid4().hex}",
            status=ActionState.FAILED.value,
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
            correlation_id=f"corr-f-{uuid4().hex[:8]}",
        )
        s.add(action)
        s.flush()
        ex = Execution(
            action_id=action.id,
            status=ExecutionState.FAILED.value,
            idempotency_key=f"ag_exec_{uuid4().hex}",
            started_at=now - timedelta(seconds=20),
            completed_at=now - timedelta(seconds=10),
        )
        s.add(ex)
        s.flush()
        for num in (1, 2):
            s.add(
                ExecutionAttempt(
                    execution_id=ex.id,
                    attempt_number=num,
                    status=ExecutionAttemptStatus.FAILED.value,
                    started_at=now - timedelta(seconds=20 - num),
                    completed_at=now - timedelta(seconds=19 - num),
                    error_type="VALIDATION_ERROR",
                )
            )
        dec = RecoveryDecision(
            id=uuid4(),
            execution_id=ex.id,
            recovery_action=RecoveryAction.RETRY.value,
            reason="budget cap",
            details={
                "snapshot_version": 1,
                "max_total_attempts": 2,
                "earliest_retry_at": (now - timedelta(seconds=5)).isoformat(),
                "required_adapter_capabilities": ["supports_retry_after_failed"],
                "verified_adapter_capabilities": ["supports_retry_after_failed"],
            },
            status=RecoveryDecisionStatus.APPROVED.value,
            decided_by="recovery-engine",
            decided_at=now - timedelta(seconds=10),
            created_at=now - timedelta(seconds=10),
            updated_at=now - timedelta(seconds=10),
        )
        s.add(dec)
        s.commit()
        act_id, dec_id = action.id, dec.id

    # Mutable runtime settings raised to 10 MUST NOT expand the decision's snapshotted budget=2.
    svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(adapter,)),
        settings=_settings(recovery_max_retry_attempts=10),
    )
    with get_session_factory()() as s, pytest.raises(ConflictError) as exc_info:
        svc.execute_decision(s, reviewer=_REV, decision_id=dec_id)
    assert exc_info.value.code == "MAX_RETRY_ATTEMPTS_EXCEEDED"
    assert adapter.execute_calls == 0
    with get_session_factory()() as s:
        assert_recovery_invariants(s, action_id=act_id, max_total_attempts=2)


def test_scenario_g_and_h_duplicates_and_concurrent_execution_race(
    env5f: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenarios G & H: caller idempotency + simultaneous recovery execution serialization."""
    agent_ids, policy_ids = env5f
    entered = threading.Event()
    release = threading.Event()
    adapter = FaultInjectingAdapter(
        execute_steps=[
            FaultScriptStep(
                kind="FAILED",
                error_type="VALIDATION_ERROR",
            ),
            FaultScriptStep(
                kind="SUCCEEDED",
                external_reference="fi_race_ok",
                entered_event=entered,
                release_event=release,
            ),
        ]
    )
    settings = _settings()
    _wire_app_adapter(monkeypatch, adapter, settings)

    with get_session_factory()() as s:
        _, raw_key = _provision_agent_and_policy(
            s, agent_ids, policy_ids, action_type="inventory.update", effect=PolicyEffect.ALLOW
        )

    app = create_app()
    caller_key = f"idem-g-{uuid4().hex}"
    with TestClient(app) as client:
        action_id, _ = _submit_and_approve(
            client,
            raw_key=raw_key,
            action_type="inventory.update",
            payload={"sku": "race-sku"},
            idem_key=caller_key,
        )
        # Same key + same payload replays.
        r_replay = client.post(
            "/api/v1/actions",
            headers={"Authorization": f"Bearer {raw_key}", "Idempotency-Key": caller_key},
            json={
                "action_type": "inventory.update",
                "name": "Step 5F action",
                "requested_payload": {"sku": "race-sku"},
                "context": {"request_source": "e2e5f"},
            },
        )
        assert r_replay.status_code == 200
        assert r_replay.headers.get("Idempotent-Replay") == "true"

        # Same key + different payload -> 409.
        r_conflict = client.post(
            "/api/v1/actions",
            headers={"Authorization": f"Bearer {raw_key}", "Idempotency-Key": caller_key},
            json={
                "action_type": "inventory.update",
                "name": "Step 5F action",
                "requested_payload": {"sku": "other"},
                "context": {"request_source": "e2e5f"},
            },
        )
        assert r_conflict.status_code == 409

        r_exec = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        exec_id = UUID(r_exec.json()["id"])

        r_dec = client.post(
            f"/api/v1/executions/{exec_id}/recovery-decisions",
            headers={"Authorization": f"Bearer {raw_key}"},
        )
        assert r_dec.status_code == 201
        dec_id = UUID(r_dec.json()["id"])

    with get_session_factory()() as s:
        _backdate_retry_window(s, dec_id)

    rec_svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(adapter,)), settings=settings
    )

    def _run_exec():
        with get_session_factory()() as sx:
            return rec_svc.execute_decision(sx, reviewer=_REV, decision_id=dec_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_run_exec)
        assert entered.wait(timeout=5.0)
        # Second simultaneous execute_decision MUST fail closed while Attempt 2 is STARTED.
        with get_session_factory()() as sx2, pytest.raises(ConflictError) as exc_info:
            rec_svc.execute_decision(sx2, reviewer=_REV, decision_id=dec_id)
        assert exc_info.value.code == "RECOVERY_DECISION_ALREADY_ATTEMPTED"
        release.set()
        res = future.result(timeout=5.0)

    assert res.decision.status is RecoveryDecisionStatus.EXECUTED
    assert adapter.execute_calls == 2
    assert adapter.side_effect_count == 1
    with get_session_factory()() as s:
        assert_recovery_invariants(s, action_id=action_id, max_total_attempts=3)


def test_scenario_i_and_j_categories_policy_deny_and_zero_secret_leak(
    env5f: tuple[list[UUID], list[UUID]],
) -> None:
    """Scenarios I & J: failure categories fail closed, DENY cannot be bypassed, zero leaks."""
    agent_ids, policy_ids = env5f
    diag_svc = FailureDiagnosisService(settings=_settings())
    evaluator = RecoveryPolicyEvaluator(
        diagnosis_service=diag_svc,
        adapter_registry=AdapterRegistry(
            adapters=(
                FaultInjectingAdapter(
                    capabilities=AdapterCapabilities(supports_retry_after_failed=False)
                ),
            )
        ),
        settings=_settings(),
    )

    with get_session_factory()() as s:
        agent, raw_key = _provision_agent_and_policy(s, agent_ids, policy_ids)
        now = utc_now()
        action = ActionRequest(
            agent_id=agent.id,
            action_type="inventory.update",
            name="deny-5f",
            requested_payload={"secret_payload": "TOP_SECRET_PAYLOAD_5F"},
            context={"tok": "TOP_SECRET_CTX_5F"},
            idempotency_key="caller_TOP_SECRET_IDEM_5F",
            status=ActionState.FAILED.value,
            policy_snapshot={
                "snapshot_version": 1,
                "final_effect": PolicyEffect.DENY.value,
                "reason_code": "MATCHED_DENY_POLICY",
                "winning_policy_id": str(uuid4()),
                "winning_policy_version": 1,
                "effective_max_risk_score_for_auto_approve": 49,
                "evaluated_policy_count": 1,
                "policies": [{"policy_id": "p-deny", "reason_code": "MATCHED"}],
            },
            correlation_id=f"corr-j-{uuid4().hex[:8]}",
        )
        s.add(action)
        s.flush()
        ex = Execution(
            action_id=action.id,
            status=ExecutionState.FAILED.value,
            idempotency_key="ag_exec_TOP_SECRET_INTERNAL_5F",
            started_at=now - timedelta(seconds=10),
            completed_at=now - timedelta(seconds=5),
        )
        s.add(ex)
        s.flush()
        s.add(
            ExecutionAttempt(
                execution_id=ex.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.FAILED.value,
                started_at=now - timedelta(seconds=10),
                completed_at=now - timedelta(seconds=5),
                error_type="HTTP_503",
                error_message="RAW_5XX_EXCEPTION_SECRET_5F",
            )
        )
        s.commit()

        diag = diag_svc.diagnose_for_agent(s, agent=agent, execution_id=ex.id)
        assert diag.category is FailureCategory.PROVIDER_UNAVAILABLE
        assert diag.certainty is FailureCertainty.POTENTIALLY_EXECUTED
        assert diag.may_have_executed is True

        elig = evaluator.evaluate_from_session(
            s, execution_id=ex.id, recovery_action=RecoveryAction.RETRY, agent=agent
        )
        assert elig.eligibility is RecoveryEligibility.INELIGIBLE

        blob = diag.model_dump_json() + elig.model_dump_json()
        for secret in (
            raw_key,
            _REVIEWER_KEY,
            "TOP_SECRET_PAYLOAD_5F",
            "TOP_SECRET_CTX_5F",
            "caller_TOP_SECRET_IDEM_5F",
            "ag_exec_TOP_SECRET_INTERNAL_5F",
            "RAW_5XX_EXCEPTION_SECRET_5F",
        ):
            assert secret not in blob


def test_h02_absent_reconciliation_unblocks_fresh_retry_without_duplicate_side_effect(
    env5f: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-02 live PG lifecycle: ambiguous retry -> ABSENT cancels D1 -> fresh D2 succeeds once."""
    import time

    agent_ids, policy_ids = env5f
    # Attempt #1: TIMEOUT (no side effect). Reconcile #1: ABSENT.
    # Attempt #2 (D1): UNKNOWN (no side effect). Reconcile #2: ABSENT -> D1 CANCELLED.
    # Attempt #3 (D2): SUCCEEDED (exactly 1 side effect recorded in adapter ledger).
    adapter = FaultInjectingAdapter(
        execute_steps=[
            FaultScriptStep(kind="TIMEOUT", error_type="NETWORK_TIMEOUT"),
            FaultScriptStep(kind="UNKNOWN", error_type="CONNECTION_RESET"),
            FaultScriptStep(
                kind="SUCCEEDED",
                external_reference="ref_h02_final_ok",
                result_summary={"status": "refunded"},
            ),
        ],
        reconcile_outcomes=[
            ReconciliationOutcome.ABSENT,
            ReconciliationOutcome.ABSENT,
        ],
    )
    settings = _settings(
        recovery_max_retry_attempts=3,
        reconciliation_max_attempts=3,
        reconciliation_backoff_seconds=1.0,
        recovery_retry_backoff_seconds=1.0,
    )
    exec_svc, _, recon_svc, _, rec_svc = _wire_app_adapter(monkeypatch, adapter, settings)

    with get_session_factory()() as s:
        agent, raw_key = _provision_agent_and_policy(
            s, agent_ids, policy_ids, action_type="payment.refund", effect=PolicyEffect.ALLOW
        )
        agent_id = agent.id

    app = create_app()
    with TestClient(app) as client:
        action_id, _ = _submit_and_approve(
            client,
            raw_key=raw_key,
            action_type="payment.refund",
            payload={"order_id": "ord_h02", "amount": 50, "currency": "USD"},
            idem_key=f"idem-h02-{uuid4().hex}",
        )

    # Step 1: Original attempt becomes ambiguous (TIMEOUT -> Execution UNKNOWN), reconcile ABSENT.
    with get_session_factory()() as s:
        ag = s.get(Agent, agent_id)
        assert ag is not None
        out1 = exec_svc.execute_action(s, agent=ag, action_id=action_id)
        exec_id = out1.response.id
        assert out1.response.status is ExecutionState.UNKNOWN
    with get_session_factory()() as s:
        r1 = recon_svc.reconcile_execution(s, execution_id=exec_id)
        assert r1.outcome is ReconciliationOutcome.ABSENT
        assert r1.execution_status is ExecutionState.UNKNOWN
    assert adapter.side_effect_count == 0

    # Step 2: Create and approve recovery decision D1 (RETRY).
    with get_session_factory()() as s:
        ag = s.get(Agent, agent_id)
        assert ag is not None
        d1 = rec_svc.create_decision(
            s, agent=ag, execution_id=exec_id, requested_action=RecoveryAction.RETRY
        )
        d1_id = d1.id
        if d1.status is RecoveryDecisionStatus.PENDING:
            d1 = rec_svc.approve_decision(s, reviewer=_REV, decision_id=d1_id)
        assert d1.status is RecoveryDecisionStatus.APPROVED

    # Step 3-4: Wait out retry backoff, then D1 starts Attempt #2 (UNKNOWN; D1 stays APPROVED).
    time.sleep(1.05)
    with get_session_factory()() as s:
        ex_d1 = rec_svc.execute_decision(s, reviewer=_REV, decision_id=d1_id)
        assert ex_d1.execution_status is ExecutionState.UNKNOWN
    with get_session_factory()() as s:
        assert s.get(RecoveryDecision, d1_id).status == RecoveryDecisionStatus.APPROVED.value
    assert adapter.side_effect_count == 0

    # Step 5-6: Authoritative ABSENT reconciliation cancels D1 with RECONCILE_ABSENT.
    time.sleep(1.05)
    with get_session_factory()() as s:
        r2 = recon_svc.reconcile_execution(s, execution_id=exec_id)
        assert r2.outcome is ReconciliationOutcome.ABSENT
        assert r2.execution_status is ExecutionState.UNKNOWN
    with get_session_factory()() as s:
        d1_row = s.get(RecoveryDecision, d1_id)
        assert d1_row is not None
        assert d1_row.status == RecoveryDecisionStatus.CANCELLED.value
        assert d1_row.status != RecoveryDecisionStatus.EXECUTED.value
        cancels = (
            s.execute(
                select(AuditEvent).where(
                    AuditEvent.execution_id == exec_id,
                    AuditEvent.event_type == "recovery.decision_cancelled",
                )
            )
            .scalars()
            .all()
        )
        assert len(cancels) == 1
        assert cancels[0].event_data["reason_codes"] == ["RECONCILE_ABSENT"]

    # Step 7: D1 cannot be executed again.
    with get_session_factory()() as s, pytest.raises(ConflictError):
        rec_svc.execute_decision(s, reviewer=_REV, decision_id=d1_id)

    # Step 8: Fresh recovery decision D2 (RETRY) can be created and approved.
    with get_session_factory()() as s:
        ag = s.get(Agent, agent_id)
        assert ag is not None
        d2 = rec_svc.create_decision(
            s, agent=ag, execution_id=exec_id, requested_action=RecoveryAction.RETRY
        )
        d2_id = d2.id
        assert d2_id != d1_id
        if d2.status is RecoveryDecisionStatus.PENDING:
            d2 = rec_svc.approve_decision(s, reviewer=_REV, decision_id=d2_id)
        assert d2.status is RecoveryDecisionStatus.APPROVED

    # Step 9: Wait out retry backoff, then D2 executes Attempt #3 once with stable idemp key.
    time.sleep(1.05)
    with get_session_factory()() as s:
        ex_d2 = rec_svc.execute_decision(s, reviewer=_REV, decision_id=d2_id)
        assert ex_d2.execution_status is ExecutionState.SUCCEEDED
    with get_session_factory()() as s:
        ex_final = assert_recovery_invariants(s, action_id=action_id)
        assert ex_final.status == ExecutionState.SUCCEEDED.value
        assert ex_final.external_reference == "ref_h02_final_ok"
        assert s.get(ActionRequest, action_id).status == ActionState.COMPLETED.value
        assert s.get(RecoveryDecision, d1_id).status == RecoveryDecisionStatus.CANCELLED.value
        assert s.get(RecoveryDecision, d2_id).status == RecoveryDecisionStatus.EXECUTED.value
        atts = (
            s.execute(
                select(ExecutionAttempt)
                .where(ExecutionAttempt.execution_id == exec_id)
                .order_by(ExecutionAttempt.attempt_number)
            )
            .scalars()
            .all()
        )
        assert [a.status for a in atts] == [
            ExecutionAttemptStatus.TIMEOUT.value,
            ExecutionAttemptStatus.UNKNOWN.value,
            ExecutionAttemptStatus.SUCCEEDED.value,
        ]
    assert adapter.execute_calls == 3
    assert adapter.side_effect_count == 1
    assert len(set(adapter.recorded_keys)) == 1
