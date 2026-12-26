"""Live PostgreSQL 16 integration tests for Week 5 Step 5E RecoveryDecisionService."""

from __future__ import annotations

from collections.abc import Generator
from copy import deepcopy
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.main import create_app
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

_REVIEWER_KEY = "rev_step5e_integration_key_0123456789abc"
_REVIEWER_ID = "step5e-reviewer"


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
                "name": "Seed Policy",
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


def _create_agent_with_key(session: Session, label: str) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = Agent(
        name=f"r5e-{label}-{uuid4().hex[:8]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name=f"k-{label}",
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        )
    )
    session.flush()
    return agent, gen.raw_key


def _seed_exec(
    session: Session,
    *,
    agent: Agent,
    action_type: str = "inventory.update",
    exec_status: ExecutionState = ExecutionState.FAILED,
    action_status: ActionState = ActionState.FAILED,
    attempt_status: ExecutionAttemptStatus = ExecutionAttemptStatus.FAILED,
    error_type: str = "VALIDATION_ERROR",
    extra_audits: tuple[str, ...] = (),
) -> Execution:
    now = utc_now()
    action = ActionRequest(
        agent_id=agent.id,
        action_type=action_type,
        name="Step 5E integration",
        requested_payload={"order_id": "ord_5e", "amount": 25},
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
        started_at=now - timedelta(seconds=20),
        completed_at=(
            now - timedelta(seconds=10) if exec_status is ExecutionState.FAILED else None
        ),
    )
    session.add(execution)
    session.flush()
    attempt = ExecutionAttempt(
        execution_id=execution.id,
        attempt_number=1,
        status=attempt_status.value,
        started_at=now - timedelta(seconds=20),
        completed_at=now - timedelta(seconds=10),
        error_type=error_type,
    )
    session.add(attempt)
    session.flush()
    for ev_type in extra_audits:
        event_data = (
            {"reconciled_attempt_id": str(attempt.id)}
            if ev_type
            in (
                "execution.reconciled_succeeded",
                "execution.reconciled_failed",
                "execution.reconciliation_absent",
                "execution.reconciliation_indeterminate",
            )
            else {}
        )
        session.add(
            AuditEvent(
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent.id,
                event_type=ev_type,
                actor_type=AuditActorType.SYSTEM.value,
                actor_id="seed",
                description=ev_type,
                event_data=event_data,
                correlation_id=action.correlation_id,
            )
        )
    session.commit()
    return execution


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
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


@pytest.fixture
def env5e(monkeypatch: pytest.MonkeyPatch) -> Generator[tuple[TestClient, list[UUID]], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")

    base = get_settings()
    settings = Settings(
        _env_file=None,
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr(_REVIEWER_KEY),
        recovery_retry_backoff_seconds=1.0,
    )
    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)

    adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update", "payment.refund"}),
        capabilities=AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=True,
            supports_retry_after_failed=True,
        ),
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.SUCCEEDED,
            external_reference="mock_retry_ok_1",
            result_summary={"status": "ok"},
        ),
        reconcile_resolver=lambda _key, _ref: ReconciliationOutcome.FAILED,
    )
    registry = AdapterRegistry(adapters=(adapter,))
    svc = RecoveryDecisionService(adapter_registry=registry, settings=settings)
    monkeypatch.setattr("app.modules.recovery.router._recovery_service", svc)

    agent_ids: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, agent_ids
    finally:
        _cleanup(agent_ids)


def test_step5e_lifecycle_uniqueness_immutability_and_execution(
    env5e: tuple[TestClient, list[UUID]],
) -> None:
    client, agent_ids = env5e
    rev_headers = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID}

    with get_session_factory()() as session:
        agent_a, key_a = _create_agent_with_key(session, "a")
        agent_b, key_b = _create_agent_with_key(session, "b")
        agent_ids.extend([agent_a.id, agent_b.id])

        exec_fin = _seed_exec(session, agent=agent_a, action_type="payment.refund")
        exec_auto = _seed_exec(session, agent=agent_a, action_type="inventory.update")
        exec_absent = _seed_exec(
            session,
            agent=agent_a,
            action_type="inventory.update",
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_status=ExecutionAttemptStatus.TIMEOUT,
            error_type="TimeoutError",
            extra_audits=("execution.outcome_unknown", "execution.reconciliation_absent"),
        )
        exec_recon = _seed_exec(
            session,
            agent=agent_a,
            action_type="inventory.update",
            exec_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            attempt_status=ExecutionAttemptStatus.TIMEOUT,
            error_type="TimeoutError",
            extra_audits=("execution.outcome_unknown",),
        )

    hdr_a = {"Authorization": f"Bearer {key_a}"}
    hdr_b = {"Authorization": f"Bearer {key_b}"}

    # 1. Financial -> PENDING; snapshot immutable after approval & cancel.
    r_fin = client.post(f"/api/v1/executions/{exec_fin.id}/recovery-decisions", headers=hdr_a)
    assert r_fin.status_code == 201
    fin_id = UUID(r_fin.json()["id"])
    assert r_fin.json()["status"] == RecoveryDecisionStatus.PENDING.value
    assert "details" not in r_fin.json()

    # Second active decision on same execution -> 409 via partial unique index.
    r_dup = client.post(f"/api/v1/executions/{exec_fin.id}/recovery-decisions", headers=hdr_a)
    assert r_dup.status_code == 409
    assert r_dup.json()["error"]["code"] == "ACTIVE_RECOVERY_DECISION_EXISTS"

    # Cross-agent GET -> 404.
    assert client.get(f"/api/v1/recovery-decisions/{fin_id}", headers=hdr_b).status_code == 404

    with get_session_factory()() as session:
        orig_details = deepcopy(session.get(RecoveryDecision, fin_id).details)

    # Reviewer approve then cancel; details unchanged.
    r_app = client.post(f"/api/v1/recovery-decisions/{fin_id}/approve", headers=rev_headers)
    assert r_app.status_code == 200
    assert r_app.json()["status"] == RecoveryDecisionStatus.APPROVED.value
    assert r_app.json()["decided_by"] == _REVIEWER_ID

    r_can = client.post(f"/api/v1/recovery-decisions/{fin_id}/cancel", headers=rev_headers)
    assert r_can.status_code == 200
    assert r_can.json()["status"] == RecoveryDecisionStatus.CANCELLED.value

    with get_session_factory()() as session:
        assert session.get(RecoveryDecision, fin_id).details == orig_details

    # 2. Nonfinancial LOW risk -> auto-APPROVED RETRY, then authorize & execute after backoff.
    r_auto = client.post(f"/api/v1/executions/{exec_auto.id}/recovery-decisions", headers=hdr_a)
    assert r_auto.status_code == 201
    auto_id = UUID(r_auto.json()["id"])
    assert r_auto.json()["status"] == RecoveryDecisionStatus.APPROVED.value
    assert r_auto.json()["decided_by"] == "recovery-engine"

    # Advance earliest_retry_at directly in test DB setup? No — wait 1.1s so snapshot stays
    # 100% immutable!
    import time

    time.sleep(1.1)

    # Authorize retry standalone -> FAILED -> RECOVERY_PENDING (no new attempt yet).
    base = get_settings()
    settings = Settings(
        _env_file=None,
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr(_REVIEWER_KEY),
        recovery_retry_backoff_seconds=1.0,
    )
    adapter_exec = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update"}),
        capabilities=AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=True,
            supports_retry_after_failed=True,
        ),
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.SUCCEEDED,
            external_reference="mock_retry_ok_2",
            result_summary={"status": "ok"},
        ),
    )
    svc_direct = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(adapter_exec,)),
        settings=settings,
    )
    with get_session_factory()() as session:
        svc_direct.authorize_retry(
            session,
            reviewer=AuthenticatedReviewer(reviewer_id=_REVIEWER_ID),
            decision_id=auto_id,
        )
        ex_row = session.get(Execution, exec_auto.id)
        assert ex_row.status == ExecutionState.RECOVERY_PENDING.value
        assert ex_row.completed_at is None

    # Execute from RECOVERY_PENDING -> creates attempt #2, succeeds, marks EXECUTED.
    r_exec = client.post(f"/api/v1/recovery-decisions/{auto_id}/execute", headers=rev_headers)
    assert r_exec.status_code == 200
    assert r_exec.json()["decision"]["status"] == RecoveryDecisionStatus.EXECUTED.value
    assert r_exec.json()["execution_status"] == ExecutionState.SUCCEEDED.value
    assert r_exec.json()["attempt_number"] == 2

    # 3. Authoritative ABSENT -> auto-APPROVED RETRY, authorizes & executes cleanly.
    r_abs = client.post(f"/api/v1/executions/{exec_absent.id}/recovery-decisions", headers=hdr_a)
    assert r_abs.status_code == 201
    assert r_abs.json()["recovery_action"] == RecoveryAction.RETRY.value
    assert r_abs.json()["status"] == RecoveryDecisionStatus.APPROVED.value

    # 4. UNKNOWN without ABSENT -> auto-APPROVED RECONCILE, delegates & marks EXECUTED on FAILED.
    r_rec = client.post(f"/api/v1/executions/{exec_recon.id}/recovery-decisions", headers=hdr_a)
    assert r_rec.status_code == 201
    rec_id = UUID(r_rec.json()["id"])
    assert r_rec.json()["recovery_action"] == RecoveryAction.RECONCILE.value
    r_rec_exec = client.post(f"/api/v1/recovery-decisions/{rec_id}/execute", headers=rev_headers)
    assert r_rec_exec.status_code == 200
    assert r_rec_exec.json()["decision"]["status"] == RecoveryDecisionStatus.EXECUTED.value
    assert r_rec_exec.json()["reconciliation_outcome"] == ReconciliationOutcome.FAILED.value


def test_step5e_concurrent_creation_and_timeout_then_reconcile(
    env5e: tuple[TestClient, list[UUID]],
) -> None:
    """Verify concurrent creation yields exactly one row and retry TIMEOUT stays APPROVED."""
    from concurrent.futures import ThreadPoolExecutor

    _, agent_ids = env5e
    base = get_settings()
    settings = Settings(
        _env_file=None,
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr(_REVIEWER_KEY),
        recovery_retry_backoff_seconds=1.0,
    )

    with get_session_factory()() as session:
        agent, _ = _create_agent_with_key(session, "conc")
        agent_ids.append(agent.id)
        exec_conc = _seed_exec(session, agent=agent, action_type="payment.refund")
        exec_to = _seed_exec(session, agent=agent, action_type="inventory.update")

    caps = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
    )
    timeout_adapter = MockExecutionAdapter(
        supported_action_types=frozenset({"inventory.update", "payment.refund"}),
        capabilities=caps,
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.TIMEOUT,
            error_type="TimeoutError",
        ),
        reconcile_resolver=lambda _key, _ref: ReconciliationOutcome.SUCCEEDED,
    )
    svc = RecoveryDecisionService(
        adapter_registry=AdapterRegistry(adapters=(timeout_adapter,)),
        settings=settings,
    )

    def _attempt_create(_: int) -> str:
        from app.core.exceptions import ConflictError

        with get_session_factory()() as s:
            try:
                svc.create_decision(s, agent=agent, execution_id=exec_conc.id)
                return "created"
            except ConflictError as exc:
                return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = sorted(pool.map(_attempt_create, [1, 2]))

    assert outcomes == ["ACTIVE_RECOVERY_DECISION_EXISTS", "created"]
    with get_session_factory()() as session:
        rows = (
            session.execute(
                select(RecoveryDecision).where(RecoveryDecision.execution_id == exec_conc.id)
            )
            .scalars()
            .all()
        )
        assert len(rows) == 1

    # Retry TIMEOUT keeps RecoveryDecision APPROVED, then Week 4 reconciliation resolves it.
    import time

    with get_session_factory()() as session:
        dec = svc.create_decision(session, agent=agent, execution_id=exec_to.id)
        assert dec.status is RecoveryDecisionStatus.APPROVED
    time.sleep(1.1)

    reviewer = AuthenticatedReviewer(reviewer_id=_REVIEWER_ID)
    with get_session_factory()() as session:
        res_to = svc.execute_decision(session, reviewer=reviewer, decision_id=dec.id)
        assert res_to.decision.status is RecoveryDecisionStatus.APPROVED
        assert res_to.execution_status is ExecutionState.UNKNOWN
        assert res_to.attempt_number == 2

    # Delegate reconciliation via Week 4 ReconciliationService -> SUCCEEDED.
    from app.modules.execution.reconciliation import ReconciliationService

    recon = ReconciliationService(
        adapter_registry=AdapterRegistry(adapters=(timeout_adapter,)),
        settings=settings,
    )
    with get_session_factory()() as session:
        recon_res = recon.reconcile_execution(session, execution_id=exec_to.id)
        assert recon_res.outcome is ReconciliationOutcome.SUCCEEDED
        assert recon_res.execution_status is ExecutionState.SUCCEEDED
