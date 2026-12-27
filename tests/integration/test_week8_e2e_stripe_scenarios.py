"""Live PostgreSQL 16 + Subprocess Isolation + Background Worker E2E tests (Week 8 Step 8C).

Exercises the complete AgentGuard pipeline with the REAL ``StripeRefundTestAdapter``,
REAL ``SubprocessExecutionRunner``, REAL ``DurableScheduler`` / ``WorkerJobHandlers``,
REAL ``ReconciliationService``, REAL ``OutcomeVerificationService``,
REAL ``FailureDiagnosisService``, REAL ``RecoveryDecisionService``,
REAL ``build_refund_agent`` LangGraph agent, and the deterministic loopback
``LocalStripeProvider`` — with zero real payment network calls.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Generator
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    AuditActorType,
    BackgroundJobStatus,
    BackgroundJobType,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    PolicyStatus,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AgentPermission,
    Approval,
    AuditEvent,
    BackgroundJob,
    Execution,
    ExecutionAttempt,
    Policy,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from app.modules.approvals.service import ApprovalService
from app.modules.audit.repository import AuditRepository
from app.modules.diagnosis import FailureCategory, FailureCertainty
from app.modules.execution import router as exec_router
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.execution.adapters.stripe_refund import STRIPE_ADAPTER_NAME
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.recovery import StaleAttemptDetector
from app.modules.recovery import router as recovery_router
from app.workers.health import WorkerMetrics
from app.workers.job_claim import BackgroundJobRepository
from app.workers.job_handlers import WorkerJobHandlers
from app.workers.job_processor import JobProcessor
from app.workers.scheduler import DurableScheduler
from examples.local_stripe_provider import LocalStripeProvider

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
for _path in (str(_ROOT), _SDK_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from agentguard import AgentGuardClient  # noqa: E402

from examples.langgraph_refund_agent import build_refund_agent  # noqa: E402
from integrations.langgraph import ProtectedToolOutcome  # noqa: E402

pytestmark = pytest.mark.integration

_SYNTHETIC_STRIPE_KEY = "sk_" + "test_" + "51Week8CStepDemoNotReal999"
_REVIEWER_KEY = "rev_week8c_test_key_0123456789ABCDEFG"
_REV_HEADERS = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "week8c-reviewer"}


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
            if action_ids:
                exec_ids = list(
                    session.execute(select(Execution.id).where(Execution.action_id.in_(action_ids)))
                    .scalars()
                    .all()
                )
                session.execute(
                    delete(BackgroundJob).where(BackgroundJob.action_request_id.in_(action_ids))
                )
                if exec_ids:
                    session.execute(
                        delete(BackgroundJob).where(BackgroundJob.execution_id.in_(exec_ids))
                    )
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
                session.execute(delete(AuditEvent).where(AuditEvent.action_id.in_(action_ids)))
                session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
            session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
            session.execute(delete(AgentPermission).where(AgentPermission.agent_id.in_(agent_ids)))
            session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
            session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        if policy_ids:
            session.execute(delete(Policy).where(Policy.id.in_(policy_ids)))
        session.commit()


def _provision(
    session: Session,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = Agent(
        name=f"w8c-refund-{uuid4().hex[:8]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)
    session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name="w8c-key",
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        )
    )
    policy = Policy(
        name=f"w8c-policy-{uuid4().hex[:8]}",
        version=1,
        action_type="payment.refund",
        effect=PolicyEffect.REQUIRE_APPROVAL.value,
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
            granted_by="w8c-test",
        )
    )
    session.commit()
    return agent, gen.raw_key


@pytest.fixture
def w8c_env() -> Generator[tuple[list[UUID], list[UUID], LocalStripeProvider], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")
    agent_ids: list[UUID] = []
    policy_ids: list[UUID] = []
    with LocalStripeProvider() as provider:
        try:
            yield agent_ids, policy_ids, provider
        finally:
            _cleanup(agent_ids, policy_ids)


def _configure_stripe_settings(
    monkeypatch: pytest.MonkeyPatch,
    provider_url: str,
    *,
    stripe_timeout: float = 5.0,
    reconciliation_max_attempts: int = 2,
    reconciliation_backoff_seconds: float = 1.0,
):
    settings = get_settings().model_copy(
        update={
            "reviewer_auth_mode": "legacy_shared_key",
            "reviewer_api_key": SecretStr(_REVIEWER_KEY),
            "rate_limit_enabled": False,
            "execution_isolation_enabled": True,
            "execution_adapter_timeout_overrides": {STRIPE_ADAPTER_NAME: stripe_timeout},
            "execution_grace_terminate_seconds": 0.5,
            "stripe_refund_adapter_enabled": True,
            "stripe_test_api_key": SecretStr(_SYNTHETIC_STRIPE_KEY),
            "stripe_api_base_url": provider_url,
            "stripe_connect_timeout_seconds": 2.0,
            "stripe_read_timeout_seconds": 8.0,
            "stripe_request_timeout_seconds": 8.0,
            "reconciliation_max_attempts": reconciliation_max_attempts,
            "reconciliation_backoff_seconds": reconciliation_backoff_seconds,
        }
    )
    # Use the real dynamic settings-driven registry (no manual router service override!).
    monkeypatch.setattr(exec_router, "_execution_service", None)
    monkeypatch.setattr(exec_router, "_verification_service", None)
    monkeypatch.setattr(exec_router, "_reconciliation_service", None)
    monkeypatch.setattr(exec_router, "_stale_detector", None)
    monkeypatch.setattr(recovery_router, "_recovery_service", None)

    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.diagnosis.router.get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.execution.router.get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.recovery.router.get_settings", lambda: settings)
    return settings


def _process_one_reconciliation_job(settings, *, execution_id: UUID) -> tuple[UUID, str]:
    """Use real DurableScheduler + WorkerJobHandlers + JobProcessor to claim & run recon job."""
    job_repo = BackgroundJobRepository()
    audit_repo = AuditRepository()
    registry = build_adapter_registry(settings)
    scheduler = DurableScheduler(
        settings=settings,
        job_repo=job_repo,
        adapter_registry=registry,
    )
    handlers = WorkerJobHandlers(
        settings=settings,
        job_repo=job_repo,
        audit_repo=audit_repo,
        adapter_registry=registry,
        stale_detector=StaleAttemptDetector(audit_repo=audit_repo, settings=settings),
        reconciliation_service=ReconciliationService(
            audit_repo=audit_repo,
            adapter_registry=registry,
            settings=settings,
        ),
        approval_service=ApprovalService(audit_repo=audit_repo),
        metrics=WorkerMetrics(),
    )
    processor = JobProcessor(
        settings=settings,
        session_factory=get_session_factory(),
        job_repo=job_repo,
        audit_repo=audit_repo,
        handlers=handlers,
        metrics=WorkerMetrics(),
    )

    with get_session_factory()() as s:
        scheduler.enqueue_unknown_reconciliations(s)
        s.commit()
        # Reset any completed/cancelled job only for explicit attempt #2 in test B2? No —
        # dedup key recon:{exec_id} ensures idempotent scheduling; we read the job row.
        job = s.execute(
            select(BackgroundJob).where(
                BackgroundJob.job_type == BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION.value,
                BackgroundJob.execution_id == execution_id,
            )
        ).scalar_one()
        job_id = job.id
        claimed = job_repo.claim_due_jobs(
            s,
            worker_id="w8c-test-worker",
            batch_size=10,
            lease_duration_seconds=30.0,
        )
        s.commit()
        target = next((item for item in claimed if item.id == job_id), None)
        assert target is not None, "Expected reconciliation job to be claimed"

    outcome = processor.process(target)
    return job_id, outcome


def _refund_state(order_id: str, amount: int, idem_key: str) -> dict:
    return {
        "customer_request": f"Refund order {order_id}",
        "order_id": order_id,
        "amount": amount,
        "currency": "USD",
        "payment_intent_id": "pi_demo_w8c_123456",
        "reason": "requested_by_customer",
        "context": {"source": "test_week8_e2e_stripe_scenarios"},
        "idempotency_key": idem_key,
    }


@pytest.mark.parametrize("run_idx", [1, 2])
def test_scenario_a_successful_refund_isolated_stripe_and_verified(
    w8c_env: tuple[list[UUID], list[UUID], LocalStripeProvider],
    monkeypatch: pytest.MonkeyPatch,
    run_idx: int,
) -> None:
    """Scenario A (run 2x for determinism): LangGraph -> Approve -> Isolated Stripe -> Verify."""
    agent_ids, policy_ids, provider = w8c_env
    provider.reset()
    provider.set_mode("succeed")
    _configure_stripe_settings(monkeypatch, provider.base_url)

    with get_session_factory()() as s:
        _, api_key = _provision(s, agent_ids, policy_ids)

    idem_key = f"w8c-a-{run_idx}-{uuid4().hex[:8]}"
    app = create_app()
    with (
        TestClient(app) as tc,
        AgentGuardClient(base_url="http://testserver", api_key=api_key, http_client=tc) as c,
    ):
        submit_runner = build_refund_agent(client=c, wait_for_approval=False)
        pending = submit_runner.invoke(_refund_state(f"ORD-A-{run_idx}", 2500, idem_key))
        assert pending["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value
        assert pending["policy_decision"] == "REQUIRE_APPROVAL"

        approve = tc.post(
            f"/api/v1/approvals/{pending['approval_id']}/approve",
            headers=_REV_HEADERS,
            json={"comment": f"Approve Scenario A run {run_idx}."},
        )
        assert approve.status_code == 200

        exec_runner = build_refund_agent(
            client=c, wait_for_approval=True, max_poll_attempts=2, poll_interval_seconds=0.0
        )
        resume_state = _refund_state(f"ORD-A-{run_idx}", 2500, idem_key)
        resume_state["action_id"] = pending["action_id"]
        executed = exec_runner.invoke(resume_state)

        assert executed["outcome"] == ProtectedToolOutcome.EXECUTED.value
        assert executed["execution_status"] == ExecutionState.SUCCEEDED.value
        assert executed["external_reference"] == "re_demo_000001"
        assert executed["idempotency_key"] == idem_key

        # Before explicit verify, verified_at MUST still be NULL.
        with get_session_factory()() as s:
            exec_row = s.get(Execution, UUID(executed["execution_id"]))
            assert exec_row is not None
            assert exec_row.completed_at is not None
            assert exec_row.verified_at is None
            stored_internal_key = exec_row.idempotency_key
            assert stored_internal_key.startswith("ag_exec_")

        # Independent outcome verification hits GET /v1/refunds/re_demo_000001.
        ver = tc.post(
            f"/api/v1/executions/{executed['execution_id']}/verify",
            headers=_REV_HEADERS,
        )
        assert ver.status_code == 200
        assert ver.json()["outcome"] == "VERIFIED"
        assert ver.json()["verified_at"] is not None

        # Re-invoking with SAME idempotency key replays original execution (0 extra side effects).
        replay = exec_runner.invoke(_refund_state(f"ORD-A-{run_idx}", 2500, idem_key))
        assert replay["execution_id"] == executed["execution_id"]
        assert replay["idempotent_replay"] is True

    snap = provider.snapshot()
    assert snap.side_effect_count == 1
    assert snap.post_request_count == 1
    assert snap.lookup_count == 1
    assert snap.refund_ids == ("re_demo_000001",)
    assert snap.idempotency_keys_seen == (stored_internal_key,)

    with get_session_factory()() as s:
        events = list(
            s.execute(
                select(AuditEvent.event_type)
                .where(AuditEvent.action_id == UUID(pending["action_id"]))
                .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
            )
            .scalars()
            .all()
        )
        attempts = list(
            s.execute(
                select(ExecutionAttempt).where(
                    ExecutionAttempt.execution_id == UUID(executed["execution_id"])
                )
            )
            .scalars()
            .all()
        )
    assert len(attempts) == 1
    assert attempts[0].status == ExecutionAttemptStatus.SUCCEEDED.value
    for required_ev in (
        "action.received",
        "approval.requested",
        "approval.approved",
        "execution.started",
        "execution.succeeded",
        "execution.verification_attempted",
        "execution.verified",
    ):
        assert required_ev in events


@pytest.mark.parametrize("run_idx", [1, 2])
def test_scenario_b1_known_reference_ambiguous_reconciled_by_worker_and_verified(
    w8c_env: tuple[list[UUID], list[UUID], LocalStripeProvider],
    monkeypatch: pytest.MonkeyPatch,
    run_idx: int,
) -> None:
    """Scenario B1 (2x): refund created & ID persisted, attempt TIMEOUT -> UNKNOWN -> worker
    reconciles via GET /v1/refunds/re_demo_000001 -> SUCCEEDED -> VERIFIED (1 side effect)."""
    agent_ids, policy_ids, provider = w8c_env
    provider.reset()
    provider.set_mode("succeed")
    settings = _configure_stripe_settings(monkeypatch, provider.base_url)

    with get_session_factory()() as s:
        agent, api_key = _provision(s, agent_ids, policy_ids)

    idem_key = f"w8c-b1-{run_idx}-{uuid4().hex[:8]}"
    app = create_app()
    with (
        TestClient(app) as tc,
        AgentGuardClient(base_url="http://testserver", api_key=api_key, http_client=tc) as c,
    ):
        # 1. Submit -> Evaluate -> Approve via real APIs.
        pending = build_refund_agent(client=c, wait_for_approval=False).invoke(
            _refund_state(f"ORD-B1-{run_idx}", 3200, idem_key)
        )
        assert pending["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value
        approve = tc.post(
            f"/api/v1/approvals/{pending['approval_id']}/approve",
            headers=_REV_HEADERS,
            json={"comment": f"Approve Scenario B1 run {run_idx}."},
        )
        assert approve.status_code == 200

        # 2. Simulate provider creating refund re_demo_000001 and AgentGuard persisting that
        #    known reference while the synchronous response timed out (UNKNOWN + TIMEOUT attempt).
        internal_exec_key = f"ag_exec_b1_{uuid4().hex}"
        prov_resp = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers={
                "Authorization": f"Bearer {_SYNTHETIC_STRIPE_KEY}",
                "Idempotency-Key": internal_exec_key,
            },
            data={
                "payment_intent": "pi_demo_w8c_123456",
                "amount": "3200",
                "metadata[agentguard_order_id]": f"ORD-B1-{run_idx}",
            },
        )
        assert prov_resp.status_code == 200
        refund_id = prov_resp.json()["id"]
        assert refund_id == "re_demo_000001"

        now = utc_now()
        with get_session_factory()() as s:
            action = s.get(ActionRequest, UUID(pending["action_id"]))
            assert action is not None
            action.status = ActionState.EXECUTING.value
            exec_row = Execution(
                id=uuid4(),
                action_id=action.id,
                status=ExecutionState.UNKNOWN.value,
                idempotency_key=internal_exec_key,
                external_reference=refund_id,
                started_at=now,
                completed_at=None,
                verified_at=None,
                result={},
                error={"outcome": "TIMEOUT", "error_type": "HardExecutionTimeout"},
            )
            attempt = ExecutionAttempt(
                id=uuid4(),
                execution_id=exec_row.id,
                attempt_number=1,
                status=ExecutionAttemptStatus.TIMEOUT.value,
                started_at=now,
                completed_at=now,
                error_type="HardExecutionTimeout",
                external_reference=refund_id,
                request_metadata={"adapter": STRIPE_ADAPTER_NAME},
                response_metadata={},
            )
            s.add(exec_row)
            s.add(attempt)
            s.add(
                AuditEvent(
                    event_type="execution.timeout",
                    actor_type=AuditActorType.SYSTEM,
                    actor_id="execution-controller",
                    agent_id=agent.id,
                    action_id=action.id,
                    execution_id=exec_row.id,
                    description="Simulated timeout after refund reference persisted.",
                    event_data={"execution_id": str(exec_row.id), "attempt_number": 1},
                    correlation_id=action.correlation_id,
                )
            )
            s.commit()
            exec_id = exec_row.id

        # 3. Diagnosis identifies NETWORK_TIMEOUT / POTENTIALLY_EXECUTED.
        diag = c.executions.get_diagnosis(exec_id)
        assert diag.category == FailureCategory.NETWORK_TIMEOUT.value
        assert diag.certainty == FailureCertainty.POTENTIALLY_EXECUTED.value
        assert diag.may_have_executed is True

        # 4. Recovery recommends RECONCILE (never RETRY!).
        rec = c.recovery.create_decision(exec_id)
        assert rec.recovery_action == RecoveryAction.RECONCILE.value
        assert rec.status == RecoveryDecisionStatus.PENDING.value

        # 5. Background worker claims & processes UNKNOWN_EXECUTION_RECONCILIATION job.
        job_id, job_outcome = _process_one_reconciliation_job(settings, execution_id=exec_id)
        assert job_outcome == "completed"

        with get_session_factory()() as s:
            exec_after = s.get(Execution, exec_id)
            action_after = s.get(ActionRequest, UUID(pending["action_id"]))
            att_after = s.execute(
                select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id)
            ).scalar_one()
            job_row = s.get(BackgroundJob, job_id)
            assert exec_after is not None and exec_after.status == ExecutionState.SUCCEEDED.value
            assert exec_after.completed_at is not None
            assert exec_after.verified_at is None  # Reconciliation != verification!
            assert exec_after.idempotency_key == internal_exec_key
            assert action_after is not None and action_after.status == ActionState.COMPLETED.value
            # Historical attempt remains immutable TIMEOUT!
            assert att_after.status == ExecutionAttemptStatus.TIMEOUT.value
            assert job_row is not None and job_row.status == BackgroundJobStatus.COMPLETED.value

        # 6. Independent outcome verification confirms business state and sets verified_at.
        ver = tc.post(f"/api/v1/executions/{exec_id}/verify", headers=_REV_HEADERS)
        assert ver.status_code == 200
        assert ver.json()["outcome"] == "VERIFIED"
        assert ver.json()["verified_at"] is not None

    snap = provider.snapshot()
    assert snap.side_effect_count == 1
    assert snap.post_request_count == 1
    assert snap.lookup_count == 2  # 1 reconcile + 1 verify
    assert snap.refund_ids == ("re_demo_000001",)


@pytest.mark.parametrize("run_idx", [1, 2])
def test_scenario_b2_unknown_reference_hard_timeout_stays_unknown_then_escalates(
    w8c_env: tuple[list[UUID], list[UUID], LocalStripeProvider],
    monkeypatch: pytest.MonkeyPatch,
    run_idx: int,
) -> None:
    """Scenario B2 (2x): TRUE subprocess hard timeout after provider creates refund (no ID
    returned) -> UNKNOWN -> diagnosis POTENTIALLY_EXECUTED -> RECONCILE -> honest INDETERMINATE
    -> stays UNKNOWN -> ESCALATED after max attempts (1 side effect, 0 retries, no fake ID)."""
    agent_ids, policy_ids, provider = w8c_env
    provider.reset()
    provider.set_mode("hang_after_create", hang_seconds=12.0)
    settings = _configure_stripe_settings(
        monkeypatch,
        provider.base_url,
        stripe_timeout=6.0,
        reconciliation_max_attempts=2,
        reconciliation_backoff_seconds=1.0,
    )

    with get_session_factory()() as s:
        _, api_key = _provision(s, agent_ids, policy_ids)

    idem_key = f"w8c-b2-{run_idx}-{uuid4().hex[:8]}"
    app = create_app()
    with (
        TestClient(app) as tc,
        AgentGuardClient(base_url="http://testserver", api_key=api_key, http_client=tc) as c,
    ):
        submit_runner = build_refund_agent(client=c, wait_for_approval=False)
        pending = submit_runner.invoke(_refund_state(f"ORD-B2-{run_idx}", 4500, idem_key))
        assert pending["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value

        approve = tc.post(
            f"/api/v1/approvals/{pending['approval_id']}/approve",
            headers=_REV_HEADERS,
            json={"comment": f"Approve Scenario B2 run {run_idx}."},
        )
        assert approve.status_code == 200

        # Real isolated subprocess hits hard timeout AFTER provider recorded the refund.
        exec_runner = build_refund_agent(
            client=c,
            wait_for_approval=True,
            max_poll_attempts=2,
            poll_interval_seconds=0.0,
            request_recovery_decision_on_unknown=True,
        )
        resume_state = _refund_state(f"ORD-B2-{run_idx}", 4500, idem_key)
        resume_state["action_id"] = pending["action_id"]
        res = exec_runner.invoke(resume_state)

        assert res["outcome"] == ProtectedToolOutcome.UNKNOWN.value
        assert res["execution_status"] == ExecutionState.UNKNOWN.value
        assert res["external_reference"] is None
        assert res["diagnosis_category"] == FailureCategory.NETWORK_TIMEOUT.value
        assert res["diagnosis_certainty"] == FailureCertainty.POTENTIALLY_EXECUTED.value
        assert res["may_have_executed"] is True
        assert res["recovery_action"] == RecoveryAction.RECONCILE.value
        exec_id = UUID(res["execution_id"])

        # Re-invoking agent MUST NOT blindly retry!
        res_again = exec_runner.invoke(resume_state)
        assert res_again["outcome"] == ProtectedToolOutcome.UNKNOWN.value
        assert res_again["execution_id"] == res["execution_id"]
        assert res_again["recovery_decision_id"] == res["recovery_decision_id"]

        # Worker reconciliation attempt #1 -> honest INDETERMINATE -> stays UNKNOWN.
        _job_id, job_outcome = _process_one_reconciliation_job(settings, execution_id=exec_id)
        assert job_outcome == "completed"

        with get_session_factory()() as s:
            exec_mid = s.get(Execution, exec_id)
            assert exec_mid is not None
            assert exec_mid.status == ExecutionState.UNKNOWN.value
            assert exec_mid.external_reference is None
            assert exec_mid.verified_at is None
            stored_internal_key = exec_mid.idempotency_key

        # Wait for reconciliation backoff (1.0s) and run attempt #2 -> ESCALATED.
        time.sleep(1.15)
        rec2 = tc.post(f"/api/v1/executions/{exec_id}/reconcile", headers=_REV_HEADERS)
        assert rec2.status_code == 200
        assert rec2.json()["outcome"] == "INDETERMINATE"
        assert rec2.json()["execution_status"] == ExecutionState.ESCALATED.value
        assert rec2.json()["action_status"] == ActionState.ESCALATED.value

    snap = provider.snapshot()
    assert snap.side_effect_count == 1
    assert snap.post_request_count == 1
    assert snap.lookup_count == 0  # Honest adapter NEVER guessed a refund ID or called GET!
    assert snap.idempotency_keys_seen == (stored_internal_key,)

    with get_session_factory()() as s:
        attempts = list(
            s.execute(select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id))
            .scalars()
            .all()
        )
        events = list(
            s.execute(
                select(AuditEvent.event_type)
                .where(AuditEvent.execution_id == exec_id)
                .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
            )
            .scalars()
            .all()
        )
        exec_final = s.get(Execution, exec_id)
        assert exec_final is not None
        assert exec_final.status == ExecutionState.ESCALATED.value
        assert exec_final.external_reference is None
        assert exec_final.verified_at is None

    assert len(attempts) == 1
    assert attempts[0].status == ExecutionAttemptStatus.TIMEOUT.value
    assert "execution.reconciliation_indeterminate" in events
    assert "execution.escalated" in events
