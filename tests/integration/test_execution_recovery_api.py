"""Live PostgreSQL 16 integration & concurrency tests for Step 4C verification & recovery."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    PolicyStatus,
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
    Execution,
    ExecutionAttempt,
    Policy,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    MockExecutionAdapter,
    ReconciliationOutcome,
    VerificationDiscrepancy,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
)
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.service import ExecutionService
from app.modules.execution.verification import OutcomeVerificationService

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_recovery_live_pg_0123456789ABCDEFGH"
_OPS_HEADERS = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "ops-alice"}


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
                session.execute(delete(AuditEvent).where(AuditEvent.action_id.in_(action_ids)))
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
            session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
            session.execute(delete(AgentPermission).where(AgentPermission.agent_id.in_(agent_ids)))
            session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
            session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        if policy_ids:
            session.execute(delete(Policy).where(Policy.id.in_(policy_ids)))
        session.commit()


def _create_executed_refund(
    client: TestClient,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    outcome: AdapterOutcome = AdapterOutcome.SUCCEEDED,
    label: str = "rec",
) -> tuple[UUID, UUID]:
    """Create, evaluate, approve, and execute a payment.refund action."""
    pepper = get_settings().api_key_pepper.get_secret_value()
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    now = utc_now()
    agent = Agent(
        name=f"{label}-{uuid4().hex[:10]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    api_key = AgentAPIKey(
        agent=agent,
        name=f"key-{label}",
        key_prefix=generated.key_prefix,
        key_hash=generated.key_hash,
        hash_algorithm=generated.hash_algorithm,
        created_at=now - timedelta(days=1),
        expires_at=now + timedelta(days=30),
    )
    policy = Policy(
        name=f"pol-{label}-{uuid4().hex[:10]}",
        version=1,
        action_type="payment.refund",
        effect=PolicyEffect.REQUIRE_APPROVAL.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"schema_version": 1},
    )
    perm = AgentPermission(agent=agent, policy=policy, is_active=True, granted_by="test")
    with get_session_factory()() as session:
        session.add_all([agent, api_key, policy, perm])
        session.commit()
        agent_ids.append(agent.id)
        policy_ids.append(policy.id)

    res_sub = client.post(
        "/api/v1/actions",
        headers={
            "Authorization": f"Bearer {generated.raw_key}",
            "Idempotency-Key": f"idem-{uuid4().hex}",
        },
        json={
            "action_type": "payment.refund",
            "name": f"Refund {label}",
            "description": "Test refund",
            "requested_payload": {"order_id": "ord-1", "amount": 50, "currency": "USD"},
            "context": {"request_source": "integration-test"},
        },
    )
    assert res_sub.status_code == 201, res_sub.text
    action_id = UUID(res_sub.json()["id"])

    res_ev = client.post(
        f"/api/v1/actions/{action_id}/evaluate",
        headers={"Authorization": f"Bearer {generated.raw_key}"},
    )
    assert res_ev.status_code == 200, res_ev.text
    approval_id = res_ev.json()["approval"]["id"]
    res_app = client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        headers=_OPS_HEADERS,
    )
    assert res_app.status_code == 200, res_app.text

    exec_adapter = MockExecutionAdapter(
        outcome_resolver=lambda cmd: AdapterResult(
            outcome=outcome,
            external_reference=f"ext_{cmd.execution_id.hex[:8]}",
            result_summary={"status": "completed"} if outcome is AdapterOutcome.SUCCEEDED else {},
        )
    )
    exec_svc = ExecutionService(adapter_registry=AdapterRegistry(adapters=(exec_adapter,)))
    with patch("app.modules.execution.router._execution_service", exec_svc):
        res_ex = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {generated.raw_key}"},
        )
        assert res_ex.status_code == 200, res_ex.text
        exec_id = UUID(res_ex.json()["id"])
    return action_id, exec_id


@pytest.fixture
def rec_env() -> Generator[tuple[TestClient, list[UUID], list[UUID]], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")

    settings = get_settings().model_copy(update={"reviewer_api_key": SecretStr(_REVIEWER_KEY)})
    agent_ids: list[UUID] = []
    policy_ids: list[UUID] = []
    app = create_app()
    try:
        with (
            patch("app.modules.approvals.dependencies.get_settings", return_value=settings),
            TestClient(app) as client,
        ):
            yield client, agent_ids, policy_ids
    finally:
        _cleanup(agent_ids, policy_ids)


def test_verification_verified_discrepancy_and_concurrency(
    rec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = rec_env
    act_ok, exec_ok = _create_executed_refund(client, agent_ids, policy_ids, label="ver-ok")
    act_disc, exec_disc = _create_executed_refund(client, agent_ids, policy_ids, label="ver-disc")

    caps = AdapterCapabilities(supports_outcome_lookup=True, supports_outcome_verification=True)
    ok_adapter = MockExecutionAdapter(capabilities=caps)
    disc_adapter = MockExecutionAdapter(
        capabilities=caps,
        verification_resolver=lambda _cmd: VerificationResult(
            outcome=VerificationOutcome.DISCREPANCY,
            checked_fields=("amount",),
            discrepancies=(
                VerificationDiscrepancy(
                    field_name="amount",
                    reason_code=VerificationReasonCode.AMOUNT_MISMATCH,
                    safe_summary="HIDDEN_TEXT",
                ),
            ),
        ),
    )

    with get_session_factory()() as session:
        orig_completed = session.get(Execution, exec_ok).completed_at

    # Concurrent verify -> exactly one 200 and one 409/claim conflict.
    ok_svc = OutcomeVerificationService(adapter_registry=AdapterRegistry(adapters=(ok_adapter,)))
    with (
        patch("app.modules.execution.router._verification_service", ok_svc),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        codes = list(
            pool.map(
                lambda _: (
                    client.post(
                        f"/api/v1/executions/{exec_ok}/verify", headers=_OPS_HEADERS
                    ).status_code
                ),
                range(2),
            )
        )
    assert sorted(codes) == [200, 409]
    assert ok_adapter.verify_count == 1
    with get_session_factory()() as session:
        ex = session.get(Execution, exec_ok)
        assert ex.status == ExecutionState.SUCCEEDED.value
        assert ex.completed_at == orig_completed
        assert ex.verified_at is not None
        assert session.get(ActionRequest, act_ok).status == ActionState.COMPLETED.value

    # Discrepancy escalates ActionRequest while preserving Execution.SUCCEEDED.
    disc_svc = OutcomeVerificationService(
        adapter_registry=AdapterRegistry(adapters=(disc_adapter,))
    )
    with patch("app.modules.execution.router._verification_service", disc_svc):
        res_d = client.post(f"/api/v1/executions/{exec_disc}/verify", headers=_OPS_HEADERS)
    assert res_d.status_code == 200
    assert res_d.json()["outcome"] == VerificationOutcome.DISCREPANCY.value
    assert "HIDDEN_TEXT" not in res_d.text
    with get_session_factory()() as session:
        ex_d = session.get(Execution, exec_disc)
        assert ex_d.status == ExecutionState.SUCCEEDED.value
        assert ex_d.verified_at is None
        assert session.get(ActionRequest, act_disc).status == ActionState.ESCALATED.value
        assert session.execute(select(func.count(RecoveryDecision.id))).scalar_one() == 0


def test_stale_started_sweep_and_reconciliation_keep_attempt_unknown(
    rec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = rec_env
    act_id, exec_id = _create_executed_refund(
        client, agent_ids, policy_ids, outcome=AdapterOutcome.TIMEOUT, label="stale"
    )
    past = utc_now() - timedelta(minutes=10)
    with get_session_factory()() as session:
        session.execute(
            update(Execution)
            .where(Execution.id == exec_id)
            .values(status=ExecutionState.EXECUTING.value, completed_at=None, started_at=past)
        )
        session.execute(
            update(ExecutionAttempt)
            .where(ExecutionAttempt.execution_id == exec_id)
            .values(status=ExecutionAttemptStatus.STARTED.value, completed_at=None, started_at=past)
        )
        session.execute(
            update(ActionRequest)
            .where(ActionRequest.id == act_id)
            .values(status=ActionState.EXECUTING.value)
        )
        session.commit()

    # Sweep stale STARTED -> UNKNOWN.
    res_sweep = client.post("/api/v1/executions/sweep-stale?limit=10", headers=_OPS_HEADERS)
    assert res_sweep.status_code == 200
    assert res_sweep.json()["marked_unknown_count"] == 1

    # Reconcile concurrently -> exactly one adapter call; historical attempt stays UNKNOWN.
    rec_adapter = MockExecutionAdapter(
        reconcile_resolver=lambda _k, _r: ReconciliationOutcome.SUCCEEDED
    )
    rec_svc = ReconciliationService(adapter_registry=AdapterRegistry(adapters=(rec_adapter,)))
    with (
        patch("app.modules.execution.router._reconciliation_service", rec_svc),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        codes = list(
            pool.map(
                lambda _: (
                    client.post(
                        f"/api/v1/executions/{exec_id}/reconcile", headers=_OPS_HEADERS
                    ).status_code
                ),
                range(2),
            )
        )
    assert sorted(codes) == [200, 409]
    assert rec_adapter.reconcile_count == 1
    with get_session_factory()() as session:
        ex = session.get(Execution, exec_id)
        att = session.execute(
            select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id)
        ).scalar_one()
        assert ex.status == ExecutionState.SUCCEEDED.value
        assert ex.completed_at is not None
        assert ex.verified_at is None  # Reconciliation never populates verified_at.
        assert att.status == ExecutionAttemptStatus.UNKNOWN.value  # Immutable history!
        assert session.get(ActionRequest, act_id).status == ActionState.COMPLETED.value
        assert session.execute(select(func.count(RecoveryDecision.id))).scalar_one() == 0


def test_incomplete_expected_state_expired_reconciling_and_audit_rollback(
    rec_env: tuple[TestClient, list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.modules.audit.repository import AuditRepository

    client, agent_ids, policy_ids = rec_env
    act_inc, exec_inc = _create_executed_refund(client, agent_ids, policy_ids, label="inc")
    act_rec, exec_rec = _create_executed_refund(
        client, agent_ids, policy_ids, outcome=AdapterOutcome.TIMEOUT, label="exp-rec"
    )
    act_rb, exec_rb = _create_executed_refund(client, agent_ids, policy_ids, label="ver-rb")

    # 1. Incomplete expected state skips adapter, emits 1 event, escalates, repeats -> 409.
    with get_session_factory()() as session:
        session.execute(
            update(ActionRequest)
            .where(ActionRequest.id == act_inc)
            .values(requested_payload={"order_id": "  "})
        )
        session.commit()
    caps = AdapterCapabilities(supports_outcome_lookup=True, supports_outcome_verification=True)
    inc_adapter = MockExecutionAdapter(capabilities=caps)
    inc_svc = OutcomeVerificationService(adapter_registry=AdapterRegistry(adapters=(inc_adapter,)))
    with patch("app.modules.execution.router._verification_service", inc_svc):
        res_inc = client.post(f"/api/v1/executions/{exec_inc}/verify", headers=_OPS_HEADERS)
        res_inc_2 = client.post(f"/api/v1/executions/{exec_inc}/verify", headers=_OPS_HEADERS)
    assert res_inc.status_code == 200
    assert res_inc.json()["action_status"] == ActionState.ESCALATED.value
    assert res_inc_2.status_code == 409
    assert inc_adapter.verify_count == 0
    with get_session_factory()() as session:
        inc_events = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.execution_id == exec_inc,
                AuditEvent.event_type == "execution.verification_indeterminate",
            )
        ).scalar_one()
        assert inc_events == 1

    # 2. Expired RECONCILING claim is reclaimed cleanly by reconcile-unknown sweep.
    past = utc_now() - timedelta(minutes=10)
    with get_session_factory()() as session:
        session.execute(
            update(Execution)
            .where(Execution.id == exec_rec)
            .values(status=ExecutionState.RECONCILING.value, completed_at=None, updated_at=past)
        )
        session.add(
            AuditEvent(
                action_id=act_rec,
                execution_id=exec_rec,
                event_type="execution.reconciliation_attempted",
                actor_type="SYSTEM",
                actor_id="reconciliation-service",
                description="Prior crashed worker claim.",
                event_data={
                    "execution_id": str(exec_rec),
                    "attempt_number": 1,
                    "claim_token": "crashed_worker_token",
                    "claimed_at": past.isoformat(),
                    "lease_expires_at": (past + timedelta(seconds=40)).isoformat(),
                },
                correlation_id="corr_crashed_rec",
                created_at=past,
            )
        )
        session.commit()
    rec_adapter = MockExecutionAdapter(
        reconcile_resolver=lambda _k, _r: ReconciliationOutcome.FAILED
    )
    rec_svc = ReconciliationService(adapter_registry=AdapterRegistry(adapters=(rec_adapter,)))
    with patch("app.modules.execution.router._reconciliation_service", rec_svc):
        res_sw = client.post("/api/v1/executions/reconcile-unknown?limit=10", headers=_OPS_HEADERS)
    assert res_sw.status_code == 200
    assert res_sw.json()["processed_count"] == 1
    with get_session_factory()() as session:
        assert session.get(Execution, exec_rec).status == ExecutionState.FAILED.value
        assert session.get(ActionRequest, act_rec).status == ActionState.FAILED.value

    # 3. Audit failure during verification claim rolls back cleanly (verified_at stays NULL).
    def _boom(*_args, **_kwargs):
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr(AuditRepository, "append", _boom)
    rb_adapter = MockExecutionAdapter(capabilities=caps)
    rb_svc = OutcomeVerificationService(adapter_registry=AdapterRegistry(adapters=(rb_adapter,)))
    with patch("app.modules.execution.router._verification_service", rb_svc):
        res_rb = client.post(f"/api/v1/executions/{exec_rb}/verify", headers=_OPS_HEADERS)
    assert res_rb.status_code == 500
    assert rb_adapter.verify_count == 0
    with get_session_factory()() as session:
        ex_rb = session.get(Execution, exec_rb)
        assert ex_rb.verified_at is None
        assert session.get(ActionRequest, act_rb).status == ActionState.COMPLETED.value


def test_reconciliation_absent_capability_matrix_and_backoff(
    rec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Authoritative ABSENT records signal without consulting supports_retry_after_absent."""
    client, agent_ids, policy_ids = rec_env
    cases = [
        (
            "abs-retry-true",
            AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=True,
                supports_retry_after_absent=True,
            ),
            ReconciliationOutcome.ABSENT,
            "execution.reconciliation_absent",
        ),
        (
            "abs-retry-false",
            AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=True,
                supports_retry_after_absent=False,
            ),
            ReconciliationOutcome.ABSENT,
            "execution.reconciliation_absent",
        ),
        (
            "abs-non-auth",
            AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=False,
            ),
            ReconciliationOutcome.INDETERMINATE,
            "execution.reconciliation_indeterminate",
        ),
    ]

    for label, caps, expected_outcome, expected_event in cases:
        act_id, exec_id = _create_executed_refund(
            client, agent_ids, policy_ids, outcome=AdapterOutcome.TIMEOUT, label=label
        )
        with get_session_factory()() as session:
            att_before = session.execute(
                select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id)
            ).scalar_one()
            orig_att_status = att_before.status
            orig_att_completed = att_before.completed_at

        adapter = MockExecutionAdapter(
            capabilities=caps,
            reconcile_resolver=lambda _k, _r: ReconciliationOutcome.ABSENT,
        )
        rec_svc = ReconciliationService(adapter_registry=AdapterRegistry(adapters=(adapter,)))
        with patch("app.modules.execution.router._reconciliation_service", rec_svc):
            res = client.post(
                f"/api/v1/executions/{exec_id}/reconcile",
                headers=_OPS_HEADERS,
            )
            assert res.status_code == 200, res.text
            body = res.json()
            assert body["outcome"] == expected_outcome.value
            assert body["execution_status"] == ExecutionState.UNKNOWN.value
            assert body["action_status"] == ActionState.EXECUTING.value

            # Non-authoritative ABSENT (downgraded to INDETERMINATE) enforces backoff on repeat.
            if expected_outcome is ReconciliationOutcome.INDETERMINATE:
                res_repeat = client.post(
                    f"/api/v1/executions/{exec_id}/reconcile",
                    headers=_OPS_HEADERS,
                )
                assert res_repeat.status_code == 409
                assert res_repeat.json()["error"]["code"] == "RECONCILIATION_BACKOFF_ACTIVE"

        with get_session_factory()() as session:
            ex = session.get(Execution, exec_id)
            act = session.get(ActionRequest, act_id)
            attempts = list(
                session.execute(
                    select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id)
                )
                .scalars()
                .all()
            )
            event_count = session.execute(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.execution_id == exec_id,
                    AuditEvent.event_type == expected_event,
                )
            ).scalar_one()
            recovery_count = session.execute(
                select(func.count(RecoveryDecision.id)).where(
                    RecoveryDecision.execution_id == exec_id
                )
            ).scalar_one()

        assert ex.status == ExecutionState.UNKNOWN.value
        assert ex.completed_at is None
        assert ex.verified_at is None
        assert act.status == ActionState.EXECUTING.value
        assert len(attempts) == 1
        assert attempts[0].status == orig_att_status
        assert attempts[0].completed_at == orig_att_completed
        assert event_count == 1
        assert recovery_count == 0
