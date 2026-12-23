"""Live PostgreSQL integration tests for the Week 3 Step 3E Evaluation Orchestrator API."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    PolicyEffect,
    PolicyStatus,
    RiskLevel,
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

pytestmark = pytest.mark.integration


def _cleanup(agent_ids: list[UUID], policy_ids: list[UUID]) -> None:
    """Clean up all committed rows created during live HTTP evaluation tests."""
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
                session.execute(delete(AuditEvent).where(AuditEvent.action_id.in_(action_ids)))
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


def _provision_agent(
    *,
    environment: AgentEnvironment = AgentEnvironment.DEVELOPMENT,
    label: str = "eval",
) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    generated = generate_api_key(environment, pepper=pepper)
    now = utc_now()
    agent = Agent(
        name=f"{label}-{uuid4().hex[:10]}",
        description="Evaluation integration test agent",
        environment=environment.value,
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
    with get_session_factory()() as session:
        session.add_all([agent, api_key])
        session.commit()
        session.refresh(agent)
    return agent, generated.raw_key


def _assign_policy(
    *,
    agent_id: UUID,
    action_type: str,
    effect: PolicyEffect,
    version: int = 1,
    priority: int = 10,
    rules: dict | None = None,
) -> Policy:
    policy = Policy(
        name=f"eval-pol-{uuid4().hex[:10]}",
        description="Evaluation integration test policy",
        version=version,
        action_type=action_type,
        effect=effect.value,
        priority=priority,
        status=PolicyStatus.ACTIVE.value,
        rules=rules if rules is not None else {"schema_version": 1},
    )
    perm = AgentPermission(
        agent_id=agent_id,
        policy=policy,
        is_active=True,
        granted_by="integration-test",
    )
    with get_session_factory()() as session:
        session.add_all([policy, perm])
        session.commit()
        session.refresh(policy)
    return policy


def _auth(raw_key: str, *, idem_key: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {raw_key}"}
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    return headers


def _submit_action(
    client: TestClient,
    raw_key: str,
    *,
    action_type: str,
    requested_payload: dict,
    context: dict | None = None,
    name: str = "Test action",
    description: str = "Evaluation test action",
) -> dict:
    res = client.post(
        "/api/v1/actions",
        headers=_auth(raw_key, idem_key=f"idem-{uuid4().hex}"),
        json={
            "action_type": action_type,
            "name": name,
            "description": description,
            "requested_payload": requested_payload,
            "context": context if context is not None else {},
        },
    )
    assert res.status_code == 201, res.text
    return res.json()


@pytest.fixture
def eval_env() -> Generator[tuple[TestClient, list[UUID], list[UUID]], None, None]:
    """Skip cleanly if PostgreSQL is offline; otherwise yield client + cleanup lists."""
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for integration tests: {exc.__class__.__name__}")

    agent_ids: list[UUID] = []
    policy_ids: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, agent_ids, policy_ids
    finally:
        _cleanup(agent_ids, policy_ids)


def test_full_evaluation_outcomes_and_zero_executions(
    eval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Exercise APPROVED, REJECTED (safety/deny/default-deny), AWAITING_APPROVAL, and ESCALATED."""
    client, agent_ids, policy_ids = eval_env
    agent, key = _provision_agent(environment=AgentEnvironment.PRODUCTION, label="outcomes")
    agent_ids.append(agent.id)

    pol_read = _assign_policy(
        agent_id=agent.id,
        action_type="inventory.read",
        effect=PolicyEffect.ALLOW,
    )
    pol_refund_deny = _assign_policy(
        agent_id=agent.id,
        action_type="payment.refund",
        effect=PolicyEffect.DENY,
        priority=1,
    )
    pol_payout_allow = _assign_policy(
        agent_id=agent.id,
        action_type="payment.payout",
        effect=PolicyEffect.ALLOW,
    )
    policy_ids.extend([pol_read.id, pol_refund_deny.id, pol_payout_allow.id])

    # 1. Low-risk ALLOW -> APPROVED
    submitted_ok = _submit_action(
        client,
        key,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli", "ticket_id": "T-1"},
    )
    res_ok = client.post(f"/api/v1/actions/{submitted_ok['id']}/evaluate", headers=_auth(key))
    assert res_ok.status_code == 200, res_ok.text
    assert res_ok.json()["status"] == ActionState.APPROVED.value
    assert res_ok.json()["approval"] is None
    assert "policy_snapshot" not in res_ok.json()

    # 2. Safety failure -> REJECTED (no secret leaked, no RiskAssessment/Approval)
    secret_val = "sk_" + "live_" + "INTEGRATION_SECRET_DO_NOT_LEAK_987654"
    submitted_bad = _submit_action(
        client,
        key,
        action_type="inventory.read",
        requested_payload={"api_key": secret_val, "target": "catalog"},
    )
    res_bad = client.post(f"/api/v1/actions/{submitted_bad['id']}/evaluate", headers=_auth(key))
    assert res_bad.status_code == 200
    assert res_bad.json()["status"] == ActionState.REJECTED.value
    assert res_bad.json()["safety"]["passed"] is False
    assert res_bad.json()["risk_assessment"] is None
    assert secret_val not in res_bad.text

    # 3. Policy DENY -> REJECTED (no RiskAssessment/Approval)
    submitted_deny = _submit_action(
        client,
        key,
        action_type="payment.refund",
        requested_payload={"order_id": "ord-1", "amount": 50},
    )
    res_deny = client.post(f"/api/v1/actions/{submitted_deny['id']}/evaluate", headers=_auth(key))
    assert res_deny.status_code == 200
    assert res_deny.json()["status"] == ActionState.REJECTED.value
    assert res_deny.json()["policy"]["decision"] == PolicyEffect.DENY.value
    assert res_deny.json()["risk_assessment"] is None
    assert res_deny.json()["approval"] is None

    # 4. Default deny (no matching policy) -> REJECTED
    submitted_default = _submit_action(
        client,
        key,
        action_type="orders.read",
        requested_payload={"target": "orders"},
    )
    res_default = client.post(
        f"/api/v1/actions/{submitted_default['id']}/evaluate",
        headers=_auth(key),
    )
    assert res_default.status_code == 200
    assert res_default.json()["status"] == ActionState.REJECTED.value
    assert res_default.json()["policy"]["reason_code"] == "NO_MATCHING_ALLOW_POLICY"

    # 5. CRITICAL risk -> ESCALATED (no Approval)
    submitted_crit = _submit_action(
        client,
        key,
        action_type="payment.payout",
        requested_payload={"amount": 5000, "currency": "USD", "target": "production_ledger"},
        context={},
    )
    res_crit = client.post(f"/api/v1/actions/{submitted_crit['id']}/evaluate", headers=_auth(key))
    assert res_crit.status_code == 200
    assert res_crit.json()["status"] == ActionState.ESCALATED.value
    assert res_crit.json()["risk_assessment"]["risk_level"] == RiskLevel.CRITICAL.value
    assert res_crit.json()["approval"] is None

    # Verify zero Execution / ExecutionAttempt records created anywhere.
    with get_session_factory()() as session:
        assert session.execute(select(func.count(Execution.id))).scalar_one() == 0
        assert session.execute(select(func.count(ExecutionAttempt.id))).scalar_one() == 0


def test_require_approval_idempotency_concurrency_and_get_endpoints(
    eval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Verify AWAITING_APPROVAL, concurrent evaluate race, replay headers, and GET routes."""
    client, agent_ids, policy_ids = eval_env
    agent, key = _provision_agent(label="race")
    agent_ids.append(agent.id)

    pol = _assign_policy(
        agent_id=agent.id,
        action_type="inventory.read",
        effect=PolicyEffect.REQUIRE_APPROVAL,
        rules={
            "schema_version": 1,
            "approval_timeout_minutes": 20,
            "approval_reason": "Requires human sign-off.",
        },
    )
    policy_ids.append(pol.id)

    submitted = _submit_action(
        client,
        key,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli"},
    )
    action_id = UUID(submitted["id"])

    def _call_eval() -> tuple[int, str | None, dict]:
        res = client.post(f"/api/v1/actions/{action_id}/evaluate", headers=_auth(key))
        return res.status_code, res.headers.get("Idempotent-Replay"), res.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: _call_eval(), range(2)))

    assert all(code == 200 for code, _, _ in results)
    replay_flags = sorted(flag or "false" for _, flag, _ in results)
    assert replay_flags == ["false", "true"]
    assert all(body["status"] == ActionState.AWAITING_APPROVAL.value for _, _, body in results)

    # GET /evaluation and GET /risk-assessments match persisted state.
    res_get = client.get(f"/api/v1/actions/{action_id}/evaluation", headers=_auth(key))
    assert res_get.status_code == 200
    assert res_get.json()["approval"]["status"] == ApprovalStatus.PENDING.value
    assert res_get.json()["approval"]["reason"] == "Requires human sign-off."

    res_hist = client.get(f"/api/v1/actions/{action_id}/risk-assessments", headers=_auth(key))
    assert res_hist.status_code == 200
    assert len(res_hist.json()["items"]) == 1

    with get_session_factory()() as session:
        risk_count = session.execute(
            select(func.count(RiskAssessment.id)).where(RiskAssessment.action_id == action_id)
        ).scalar_one()
        approval_count = session.execute(
            select(func.count(Approval.id)).where(Approval.action_id == action_id)
        ).scalar_one()
        audit_count = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action_id == action_id,
                AuditEvent.event_type == "approval.requested",
            )
        ).scalar_one()
    assert risk_count == 1
    assert approval_count == 1
    assert audit_count == 1


def test_cross_agent_isolation_returns_404(
    eval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Agent B must get 404 on Agent A's evaluate, evaluation, and risk-assessments endpoints."""
    client, agent_ids, policy_ids = eval_env
    agent_a, key_a = _provision_agent(label="iso-a")
    agent_b, key_b = _provision_agent(label="iso-b")
    agent_ids.extend([agent_a.id, agent_b.id])

    pol = _assign_policy(
        agent_id=agent_a.id,
        action_type="inventory.read",
        effect=PolicyEffect.ALLOW,
    )
    policy_ids.append(pol.id)

    submitted = _submit_action(
        client,
        key_a,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
    )
    action_id = submitted["id"]

    assert (
        client.post(f"/api/v1/actions/{action_id}/evaluate", headers=_auth(key_b)).status_code
        == 404
    )
    assert (
        client.get(f"/api/v1/actions/{action_id}/evaluation", headers=_auth(key_b)).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/actions/{action_id}/risk-assessments",
            headers=_auth(key_b),
        ).status_code
        == 404
    )


def test_atomic_rollback_when_audit_fails_during_evaluation(
    eval_env: tuple[TestClient, list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If AuditRepository.append fails, action stays RECEIVED with zero RiskAssessment rows."""
    client, agent_ids, policy_ids = eval_env
    agent, key = _provision_agent(label="rollback")
    agent_ids.append(agent.id)

    pol = _assign_policy(
        agent_id=agent.id,
        action_type="inventory.read",
        effect=PolicyEffect.ALLOW,
    )
    policy_ids.append(pol.id)

    submitted = _submit_action(
        client,
        key,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
    )
    action_id = UUID(submitted["id"])

    def _boom(*_args, **_kwargs):
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr(AuditRepository, "append", _boom)
    res = client.post(f"/api/v1/actions/{action_id}/evaluate", headers=_auth(key))
    assert res.status_code == 500

    with get_session_factory()() as session:
        action = session.execute(
            select(ActionRequest).where(ActionRequest.id == action_id)
        ).scalar_one()
        risk_count = session.execute(
            select(func.count(RiskAssessment.id)).where(RiskAssessment.action_id == action_id)
        ).scalar_one()
        approval_count = session.execute(
            select(func.count(Approval.id)).where(Approval.action_id == action_id)
        ).scalar_one()
        eval_audit_count = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action_id == action_id,
                AuditEvent.event_type.in_(
                    (
                        "action.safety_rejected",
                        "action.policy_denied",
                        "action.approved",
                        "approval.requested",
                        "action.escalated",
                    )
                ),
            )
        ).scalar_one()
    assert action.status == ActionState.RECEIVED.value
    assert action.policy_snapshot == {}
    assert risk_count == 0
    assert approval_count == 0
    assert eval_audit_count == 0
