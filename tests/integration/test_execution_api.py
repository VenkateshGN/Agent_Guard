"""Live PostgreSQL 16 integration & concurrency tests for Step 4B Execution Controller."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, func, select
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
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from app.modules.audit.repository import AuditRepository
from app.modules.execution.adapters import (
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    MockExecutionAdapter,
)
from app.modules.execution.service import ExecutionService

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_exec_live_pg_key_0123456789ABCDEFGH"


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


def _provision_approved_action(
    client: TestClient,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    action_type: str = "inventory.read",
    effect: PolicyEffect = PolicyEffect.ALLOW,
    require_human_approval: bool = False,
    label: str = "exec",
    evaluate: bool = True,
) -> tuple[UUID, str, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    now = utc_now()
    agent = Agent(
        name=f"{label}-{uuid4().hex[:10]}",
        description="Execution integration test agent",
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
        description="Execution test policy",
        version=1,
        action_type=action_type,
        effect=effect.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"schema_version": 1},
    )
    perm = AgentPermission(
        agent=agent,
        policy=policy,
        is_active=True,
        granted_by="integration-test",
    )
    with get_session_factory()() as session:
        session.add_all([agent, api_key, policy, perm])
        session.commit()
        agent_id, policy_id = agent.id, policy.id
    agent_ids.append(agent_id)
    policy_ids.append(policy_id)

    corr_id = f"corr_exec_{uuid4().hex[:12]}"
    payload = (
        {"target": "catalog"}
        if action_type == "inventory.read"
        else {"order_id": "o-1", "amount": 10}
    )
    res_sub = client.post(
        "/api/v1/actions",
        headers={
            "Authorization": f"Bearer {generated.raw_key}",
            "Idempotency-Key": f"idem-{uuid4().hex}",
            "X-Correlation-ID": corr_id,
        },
        json={
            "action_type": action_type,
            "name": f"Action {label}",
            "description": f"Execution test {label}",
            "requested_payload": payload,
            "context": {"request_source": "integration-test"},
        },
    )
    assert res_sub.status_code == 201, res_sub.text
    action_id = UUID(res_sub.json()["id"])

    if evaluate:
        res_ev = client.post(
            f"/api/v1/actions/{action_id}/evaluate",
            headers={"Authorization": f"Bearer {generated.raw_key}"},
        )
        assert res_ev.status_code == 200, res_ev.text
        if require_human_approval:
            approval_id = res_ev.json()["approval"]["id"]
            res_app = client.post(
                f"/api/v1/approvals/{approval_id}/approve",
                headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "reviewer-exec"},
            )
            assert res_app.status_code == 200, res_app.text
    return action_id, generated.raw_key, corr_id


@pytest.fixture
def exec_env() -> Generator[tuple[TestClient, list[UUID], list[UUID]], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for integration tests: {exc.__class__.__name__}")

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


def test_e2e_auto_and_human_approved_execution_and_get_endpoints(
    exec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = exec_env
    action_auto, key_auto, corr_auto = _provision_approved_action(
        client, agent_ids, policy_ids, label="auto"
    )
    action_human, key_human, _ = _provision_approved_action(
        client,
        agent_ids,
        policy_ids,
        effect=PolicyEffect.REQUIRE_APPROVAL,
        require_human_approval=True,
        label="human",
    )

    res_auto = client.post(
        f"/api/v1/actions/{action_auto}/execute",
        headers={"Authorization": f"Bearer {key_auto}"},
    )
    assert res_auto.status_code == 200, res_auto.text
    assert res_auto.headers["X-Correlation-ID"] == corr_auto
    body = res_auto.json()
    assert body["status"] == ExecutionState.SUCCEEDED.value
    assert body["completed_at"] is not None
    assert body["verified_at"] is None
    assert "idempotency_key" not in body

    # Replay returns Idempotent-Replay: true and same Execution ID.
    res_replay = client.post(
        f"/api/v1/actions/{action_auto}/execute",
        headers={"Authorization": f"Bearer {key_auto}"},
    )
    assert res_replay.status_code == 200
    assert res_replay.headers["Idempotent-Replay"] == "true"
    assert res_replay.json()["id"] == body["id"]

    # GET endpoints + cross-agent isolation (404).
    assert (
        client.get(
            f"/api/v1/actions/{action_auto}/execution",
            headers={"Authorization": f"Bearer {key_auto}"},
        ).status_code
        == 200
    )
    res_attempts = client.get(
        f"/api/v1/actions/{action_auto}/execution/attempts",
        headers={"Authorization": f"Bearer {key_auto}"},
    )
    assert res_attempts.status_code == 200
    assert len(res_attempts.json()["items"]) == 1
    assert res_attempts.json()["items"][0]["status"] == ExecutionAttemptStatus.SUCCEEDED.value
    assert res_attempts.json()["items"][0]["completed_at"] is not None

    res_list = client.get("/api/v1/executions", headers={"Authorization": f"Bearer {key_auto}"})
    assert res_list.status_code == 200
    assert res_list.json()["total"] == 1

    # Human-approved action executes cleanly.
    res_hum = client.post(
        f"/api/v1/actions/{action_human}/execute",
        headers={"Authorization": f"Bearer {key_human}"},
    )
    assert res_hum.status_code == 200
    assert res_hum.json()["status"] == ExecutionState.SUCCEEDED.value

    # Cross-agent access -> 404.
    assert (
        client.post(
            f"/api/v1/actions/{action_auto}/execute",
            headers={"Authorization": f"Bearer {key_human}"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/actions/{action_auto}/execution",
            headers={"Authorization": f"Bearer {key_human}"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/actions/{action_auto}/execution/attempts",
            headers={"Authorization": f"Bearer {key_human}"},
        ).status_code
        == 404
    )

    with get_session_factory()() as session:
        exec_row = session.execute(
            select(Execution).where(Execution.action_id == action_auto)
        ).scalar_one()
        action_row = session.get(ActionRequest, action_auto)
        assert action_row is not None and action_row.status == ActionState.COMPLETED.value
        assert exec_row.idempotency_key.startswith("ag_exec_")
        assert exec_row.idempotency_key != action_row.idempotency_key


def test_unapproved_action_and_unregistered_adapter_rejected(
    exec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = exec_env
    action_recv, key_recv, _ = _provision_approved_action(
        client, agent_ids, policy_ids, label="unapproved", evaluate=False
    )
    res_409 = client.post(
        f"/api/v1/actions/{action_recv}/execute",
        headers={"Authorization": f"Bearer {key_recv}"},
    )
    assert res_409.status_code == 409
    assert res_409.json()["error"]["code"] == "ACTION_NOT_APPROVED"

    action_unreg, key_unreg, _ = _provision_approved_action(
        client,
        agent_ids,
        policy_ids,
        action_type="orders.unknown_op",
        effect=PolicyEffect.ALLOW,
        require_human_approval=True,
        label="unreg",
    )
    res_422 = client.post(
        f"/api/v1/actions/{action_unreg}/execute",
        headers={"Authorization": f"Bearer {key_unreg}"},
    )
    assert res_422.status_code == 422
    assert res_422.json()["error"]["code"] == "UNSUPPORTED_ACTION_TYPE"
    with get_session_factory()() as session:
        act_unreg = session.get(ActionRequest, action_unreg)
        assert act_unreg is not None and act_unreg.status == ActionState.APPROVED.value


def test_timeout_outcome_and_stuck_crash_recovery_block_duplicate_calls(
    exec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = exec_env
    action_id, key, _ = _provision_approved_action(client, agent_ids, policy_ids, label="timeout")

    timeout_adapter = MockExecutionAdapter(
        outcome_resolver=lambda _cmd: AdapterResult(
            outcome=AdapterOutcome.TIMEOUT,
            error_type="TimeoutError",
            error_message="Provider timed out.",
            retryable=True,
        )
    )
    svc = ExecutionService(adapter_registry=AdapterRegistry(adapters=(timeout_adapter,)))
    with patch("app.modules.execution.router._execution_service", svc):
        res = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {key}"},
        )
        assert res.status_code == 200
        assert res.json()["status"] == ExecutionState.UNKNOWN.value
        assert res.json()["completed_at"] is None
        assert res.json()["verified_at"] is None

        # Repeating execute never re-invokes adapter.
        res_dup = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {key}"},
        )
        assert res_dup.status_code == 200
        assert res_dup.headers["Idempotent-Replay"] == "true"
        assert timeout_adapter.invocation_count == 1

    with get_session_factory()() as session:
        act = session.get(ActionRequest, action_id)
        assert act is not None and act.status == ActionState.EXECUTING.value
        attempt = session.execute(
            select(ExecutionAttempt)
            .join(Execution, Execution.id == ExecutionAttempt.execution_id)
            .where(Execution.action_id == action_id)
        ).scalar_one()
        assert attempt.status == ExecutionAttemptStatus.TIMEOUT.value
        assert attempt.completed_at is not None


def test_concurrent_execute_calls_invoke_adapter_exactly_once(
    exec_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = exec_env
    action_id, key, _ = _provision_approved_action(client, agent_ids, policy_ids, label="race")
    adapter = MockExecutionAdapter()
    svc = ExecutionService(adapter_registry=AdapterRegistry(adapters=(adapter,)))

    with (
        patch("app.modules.execution.router._execution_service", svc),
        ThreadPoolExecutor(max_workers=2) as pool,
    ):
        results = list(
            pool.map(
                lambda _: client.post(
                    f"/api/v1/actions/{action_id}/execute",
                    headers={"Authorization": f"Bearer {key}"},
                ),
                range(2),
            )
        )

    assert all(r.status_code == 200 for r in results)
    replay_flags = sorted(r.headers.get("Idempotent-Replay", "false") for r in results)
    assert replay_flags == ["false", "true"]
    assert adapter.invocation_count == 1

    with get_session_factory()() as session:
        exec_count = session.execute(
            select(func.count(Execution.id)).where(Execution.action_id == action_id)
        ).scalar_one()
        attempt_count = session.execute(
            select(func.count(ExecutionAttempt.id))
            .join(Execution, Execution.id == ExecutionAttempt.execution_id)
            .where(Execution.action_id == action_id)
        ).scalar_one()
        started_audits = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action_id == action_id,
                AuditEvent.event_type == "execution.started",
            )
        ).scalar_one()
    assert exec_count == 1
    assert attempt_count == 1
    assert started_audits == 1


def test_phase1_audit_failure_rolls_back_and_blocks_adapter(
    exec_env: tuple[TestClient, list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, agent_ids, policy_ids = exec_env
    action_id, key, _ = _provision_approved_action(client, agent_ids, policy_ids, label="rb")
    adapter = MockExecutionAdapter()
    svc = ExecutionService(adapter_registry=AdapterRegistry(adapters=(adapter,)))

    def _boom(*_args, **_kwargs):
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr(AuditRepository, "append", _boom)
    with patch("app.modules.execution.router._execution_service", svc):
        res = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": f"Bearer {key}"},
        )
    assert res.status_code == 500
    assert adapter.invocation_count == 0

    with get_session_factory()() as session:
        act = session.get(ActionRequest, action_id)
        exec_count = session.execute(
            select(func.count(Execution.id)).where(Execution.action_id == action_id)
        ).scalar_one()
    assert act is not None and act.status == ActionState.APPROVED.value
    assert exec_count == 0
