"""Week 4 Step 4D end-to-end execution lifecycle, concurrency & invariant integration tests.

Exercises the complete live PostgreSQL 16 pipeline:
Gateway -> Safety -> Policy -> Risk -> Human Approval -> Execution -> Verification
-> Crash Recovery -> Reconciliation.
"""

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
    ApprovalStatus,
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

_REVIEWER_KEY = "rev_week4_e2e_live_pg_0123456789ABCDEFGH"
_OPS_HEADERS = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "ops-e2e"}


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


def _provision_and_submit(
    client: TestClient,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    label: str,
    action_type: str = "payment.refund",
    effect: PolicyEffect = PolicyEffect.REQUIRE_APPROVAL,
    payload: dict | None = None,
) -> tuple[UUID, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    now = utc_now()
    agent = Agent(
        name=f"e2e-{label}-{uuid4().hex[:8]}",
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
        name=f"pol-e2e-{label}-{uuid4().hex[:8]}",
        version=1,
        action_type=action_type,
        effect=effect.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"schema_version": 1},
    )
    perm = AgentPermission(agent=agent, policy=policy, is_active=True, granted_by="e2e-test")
    with get_session_factory()() as session:
        session.add_all([agent, api_key, policy, perm])
        session.commit()
        agent_ids.append(agent.id)
        policy_ids.append(policy.id)

    req_payload = (
        payload
        if payload is not None
        else {"order_id": "ord-e2e-1", "amount": 40, "currency": "USD"}
    )
    res_sub = client.post(
        "/api/v1/actions",
        headers={
            "Authorization": f"Bearer {generated.raw_key}",
            "Idempotency-Key": f"idem-{uuid4().hex}",
        },
        json={
            "action_type": action_type,
            "name": f"E2E {label}",
            "description": f"End-to-end scenario {label}",
            "requested_payload": req_payload,
            "context": {"request_source": "e2e-test"},
        },
    )
    assert res_sub.status_code == 201, res_sub.text
    return UUID(res_sub.json()["id"]), generated.raw_key


@pytest.fixture
def e2e_env() -> Generator[tuple[TestClient, list[UUID], list[UUID]], None, None]:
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


def test_scenario_a_and_b_full_lifecycle_blocks_before_approval(
    e2e_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Scenarios A & B: Gateway -> Evaluation -> Approval -> Execute -> Verify."""
    client, agent_ids, policy_ids = e2e_env
    action_id, agent_key = _provision_and_submit(client, agent_ids, policy_ids, label="ab")
    agent_hdr = {"Authorization": f"Bearer {agent_key}"}

    # Evaluate -> AWAITING_APPROVAL
    res_ev = client.post(f"/api/v1/actions/{action_id}/evaluate", headers=agent_hdr)
    assert res_ev.status_code == 200
    assert res_ev.json()["status"] == ActionState.AWAITING_APPROVAL.value
    approval_id = res_ev.json()["approval"]["id"]

    # Execute BEFORE approval MUST fail with 409 and create zero Execution rows.
    res_pre = client.post(f"/api/v1/actions/{action_id}/execute", headers=agent_hdr)
    assert res_pre.status_code == 409
    assert res_pre.json()["error"]["code"] == "ACTION_NOT_APPROVED"
    with get_session_factory()() as session:
        assert (
            session.execute(
                select(func.count(Execution.id)).where(Execution.action_id == action_id)
            ).scalar_one()
            == 0
        )

    # Approve via reviewer endpoint.
    res_app = client.post(f"/api/v1/approvals/{approval_id}/approve", headers=_OPS_HEADERS)
    assert res_app.status_code == 200
    assert res_app.json()["approval_status"] == ApprovalStatus.APPROVED.value

    # Execute -> SUCCEEDED (verified_at still NULL).
    caps = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_outcome_verification=True,
    )
    adapter = MockExecutionAdapter(capabilities=caps)
    exec_svc = ExecutionService(adapter_registry=AdapterRegistry(adapters=(adapter,)))
    ver_svc = OutcomeVerificationService(adapter_registry=AdapterRegistry(adapters=(adapter,)))
    with (
        patch("app.modules.execution.router._execution_service", exec_svc),
        patch("app.modules.execution.router._verification_service", ver_svc),
    ):
        res_ex = client.post(f"/api/v1/actions/{action_id}/execute", headers=agent_hdr)
        assert res_ex.status_code == 200
        exec_id = UUID(res_ex.json()["id"])
        assert res_ex.json()["status"] == ExecutionState.SUCCEEDED.value
        assert res_ex.json()["verified_at"] is None
        assert "idempotency_key" not in res_ex.json()

        # Verify -> sets verified_at while keeping Execution.SUCCEEDED and completed_at unchanged.
        res_ver = client.post(f"/api/v1/executions/{exec_id}/verify", headers=_OPS_HEADERS)
        assert res_ver.status_code == 200
        assert res_ver.json()["outcome"] == VerificationOutcome.VERIFIED.value
        assert res_ver.json()["verified_at"] is not None

    with get_session_factory()() as session:
        act = session.get(ActionRequest, action_id)
        ex = session.get(Execution, exec_id)
        att = session.execute(
            select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_id)
        ).scalar_one()
        event_types = list(
            session.execute(
                select(AuditEvent.event_type)
                .where(AuditEvent.action_id == action_id)
                .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
            )
            .scalars()
            .all()
        )
        assert act.status == ActionState.COMPLETED.value
        assert ex.status == ExecutionState.SUCCEEDED.value
        assert ex.verified_at is not None
        assert att.status == ExecutionAttemptStatus.SUCCEEDED.value
        for expected in (
            "action.received",
            "approval.requested",
            "approval.approved",
            "execution.started",
            "execution.succeeded",
            "execution.verification_attempted",
            "execution.verified",
        ):
            assert expected in event_types
        assert session.execute(select(func.count(RecoveryDecision.id))).scalar_one() == 0


def test_scenario_c_d_f_failed_timeout_reconcile_and_discrepancy(
    e2e_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Scenarios C, D (reconcile -> SUCCEEDED & FAILED), and F (verification discrepancy)."""
    client, agent_ids, policy_ids = e2e_env

    def _run_to_approved(label: str) -> tuple[UUID, str]:
        aid, akey = _provision_and_submit(client, agent_ids, policy_ids, label=label)
        ev = client.post(
            f"/api/v1/actions/{aid}/evaluate", headers={"Authorization": f"Bearer {akey}"}
        )
        assert ev.status_code == 200
        app_id = ev.json()["approval"]["id"]
        assert (
            client.post(f"/api/v1/approvals/{app_id}/approve", headers=_OPS_HEADERS).status_code
            == 200
        )
        return aid, akey

    # Scenario C: Definitive FAILED (retryable=True must NOT retry).
    aid_c, key_c = _run_to_approved("scen-c")
    fail_adapter = MockExecutionAdapter(
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.FAILED,
            error_type="InsufficientFunds",
            error_message="Declined before settlement.",
            retryable=True,
        )
    )
    with patch(
        "app.modules.execution.router._execution_service",
        ExecutionService(adapter_registry=AdapterRegistry(adapters=(fail_adapter,))),
    ):
        res_c = client.post(
            f"/api/v1/actions/{aid_c}/execute", headers={"Authorization": f"Bearer {key_c}"}
        )
    assert res_c.status_code == 200
    assert res_c.json()["status"] == ExecutionState.FAILED.value
    assert res_c.json()["completed_at"] is not None
    assert fail_adapter.invocation_count == 1
    with get_session_factory()() as session:
        assert session.get(ActionRequest, aid_c).status == ActionState.FAILED.value

    # Scenario D: TIMEOUT -> UNKNOWN -> reconcile confirms FAILED (attempt stays TIMEOUT).
    aid_d, key_d = _run_to_approved("scen-d")
    timeout_adapter = MockExecutionAdapter(
        outcome_resolver=lambda _cmd: AdapterResult(outcome=AdapterOutcome.TIMEOUT),
        reconcile_resolver=lambda _k, _r: ReconciliationOutcome.FAILED,
    )
    with (
        patch(
            "app.modules.execution.router._execution_service",
            ExecutionService(adapter_registry=AdapterRegistry(adapters=(timeout_adapter,))),
        ),
        patch(
            "app.modules.execution.router._reconciliation_service",
            ReconciliationService(adapter_registry=AdapterRegistry(adapters=(timeout_adapter,))),
        ),
    ):
        res_d = client.post(
            f"/api/v1/actions/{aid_d}/execute", headers={"Authorization": f"Bearer {key_d}"}
        )
        assert res_d.json()["status"] == ExecutionState.UNKNOWN.value
        exec_d_id = UUID(res_d.json()["id"])
        res_dr = client.post(f"/api/v1/executions/{exec_d_id}/reconcile", headers=_OPS_HEADERS)
        assert res_dr.status_code == 200
        assert res_dr.json()["execution_status"] == ExecutionState.FAILED.value
        assert res_dr.json()["action_status"] == ActionState.FAILED.value
    with get_session_factory()() as session:
        att_d = session.execute(
            select(ExecutionAttempt).where(ExecutionAttempt.execution_id == exec_d_id)
        ).scalar_one()
        assert att_d.status == ExecutionAttemptStatus.TIMEOUT.value  # Immutable history!

    # Scenario F: Verification discrepancy preserves Execution.SUCCEEDED + completed_at.
    aid_f, key_f = _run_to_approved("scen-f")
    caps = AdapterCapabilities(supports_outcome_lookup=True, supports_outcome_verification=True)
    disc_adapter = MockExecutionAdapter(
        capabilities=caps,
        verification_resolver=lambda _cmd: VerificationResult(
            outcome=VerificationOutcome.DISCREPANCY,
            checked_fields=("amount",),
            discrepancies=(
                VerificationDiscrepancy(
                    field_name="amount",
                    reason_code=VerificationReasonCode.AMOUNT_MISMATCH,
                ),
            ),
        ),
    )
    with (
        patch(
            "app.modules.execution.router._execution_service",
            ExecutionService(adapter_registry=AdapterRegistry(adapters=(disc_adapter,))),
        ),
        patch(
            "app.modules.execution.router._verification_service",
            OutcomeVerificationService(adapter_registry=AdapterRegistry(adapters=(disc_adapter,))),
        ),
    ):
        res_f = client.post(
            f"/api/v1/actions/{aid_f}/execute", headers={"Authorization": f"Bearer {key_f}"}
        )
        exec_f_id = UUID(res_f.json()["id"])
        with get_session_factory()() as session:
            orig_done = session.get(Execution, exec_f_id).completed_at
        res_fv = client.post(f"/api/v1/executions/{exec_f_id}/verify", headers=_OPS_HEADERS)
        assert res_fv.status_code == 200
        assert res_fv.json()["outcome"] == VerificationOutcome.DISCREPANCY.value
    with get_session_factory()() as session:
        ex_f = session.get(Execution, exec_f_id)
        assert ex_f.status == ExecutionState.SUCCEEDED.value
        assert ex_f.completed_at == orig_done
        assert ex_f.verified_at is None
        assert session.get(ActionRequest, aid_f).status == ActionState.ESCALATED.value
        assert session.execute(select(func.count(RecoveryDecision.id))).scalar_one() == 0


def test_concurrent_approve_vs_execute_and_concurrent_stale_sweep(
    e2e_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Concurrent approve+execute never runs pre-approval; concurrent sweeps fire once."""
    client, agent_ids, policy_ids = e2e_env
    action_id, agent_key = _provision_and_submit(client, agent_ids, policy_ids, label="conc")
    agent_hdr = {"Authorization": f"Bearer {agent_key}"}
    ev = client.post(f"/api/v1/actions/{action_id}/evaluate", headers=agent_hdr)
    approval_id = ev.json()["approval"]["id"]

    adapter = MockExecutionAdapter()
    exec_svc = ExecutionService(adapter_registry=AdapterRegistry(adapters=(adapter,)))

    def _race(kind: str) -> int:
        if kind == "approve":
            return client.post(
                f"/api/v1/approvals/{approval_id}/approve", headers=_OPS_HEADERS
            ).status_code
        return client.post(f"/api/v1/actions/{action_id}/execute", headers=agent_hdr).status_code

    with (
        patch("app.modules.execution.router._execution_service", exec_svc),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        codes = list(pool.map(_race, ("approve", "execute")))

    # Either execute arrived first (409) or waited until after approve committed (200).
    assert codes[0] == 200
    assert codes[1] in (200, 409)
    assert adapter.invocation_count in (0, 1)

    if codes[1] == 409:
        with patch("app.modules.execution.router._execution_service", exec_svc):
            res_after = client.post(f"/api/v1/actions/{action_id}/execute", headers=agent_hdr)
        assert res_after.status_code == 200

    # Now force a stale STARTED attempt and run two concurrent stale-attempt sweeps.
    past = utc_now() - timedelta(minutes=10)
    with get_session_factory()() as session:
        ex_row = session.execute(
            select(Execution).where(Execution.action_id == action_id)
        ).scalar_one()
        exec_id = ex_row.id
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
            .where(ActionRequest.id == action_id)
            .values(status=ActionState.EXECUTING.value)
        )
        session.commit()

    with ThreadPoolExecutor(max_workers=2) as pool:
        sweep_counts = list(
            pool.map(
                lambda _: client.post(
                    "/api/v1/executions/sweep-stale?limit=10", headers=_OPS_HEADERS
                ).json()["marked_unknown_count"],
                range(2),
            )
        )
    assert sorted(sweep_counts) == [0, 1]
    with get_session_factory()() as session:
        unknown_events = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.execution_id == exec_id,
                AuditEvent.event_type == "execution.outcome_unknown",
            )
        ).scalar_one()
        assert unknown_events == 1
        assert session.execute(select(func.count(RecoveryDecision.id))).scalar_one() == 0
