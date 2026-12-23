"""Live PostgreSQL 16 integration & concurrency tests for the Human Approval Manager.

All concurrency tests execute independent HTTP requests backed by independent SQLAlchemy
sessions hitting real PostgreSQL ``SELECT ... FOR UPDATE`` locks.
"""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, timedelta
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
    AuditActorType,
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

_REVIEWER_KEY = "rev_live_pg_integration_key_0123456789ABCDEF"


def _reviewer_headers(
    reviewer_id: str = "reviewer-alice",
    *,
    corr_id: str | None = None,
) -> dict[str, str]:
    headers = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": reviewer_id}
    if corr_id is not None:
        headers["X-Correlation-ID"] = corr_id
    return headers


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


def _provision_pending_approval(
    client: TestClient,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    label: str = "appr",
    approval_reason: str = "Requires human review.",
    secret_marker: str | None = None,
) -> tuple[UUID, UUID, str]:
    """Create agent + policy, submit action, evaluate to AWAITING_APPROVAL, return IDs + corr."""
    pepper = get_settings().api_key_pepper.get_secret_value()
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    now = utc_now()
    agent = Agent(
        name=f"{label}-{uuid4().hex[:10]}",
        description="Approval integration test agent",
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
        description="Require approval test policy",
        version=1,
        action_type="inventory.read",
        effect=PolicyEffect.REQUIRE_APPROVAL.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={
            "schema_version": 1,
            "approval_timeout_minutes": 30,
            "approval_reason": approval_reason,
        },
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

    payload: dict = {"target": "catalog"}
    if secret_marker is not None:
        payload["note"] = secret_marker

    action_corr = f"corr_orig_{uuid4().hex[:12]}"
    res_submit = client.post(
        "/api/v1/actions",
        headers={
            "Authorization": f"Bearer {generated.raw_key}",
            "Idempotency-Key": f"idem-{uuid4().hex}",
            "X-Correlation-ID": action_corr,
        },
        json={
            "action_type": "inventory.read",
            "name": f"Action {label}",
            "description": f"Approval test {label}",
            "requested_payload": payload,
            "context": {"request_source": "integration-test"},
        },
    )
    assert res_submit.status_code == 201, res_submit.text
    action_id = UUID(res_submit.json()["id"])

    res_eval = client.post(
        f"/api/v1/actions/{action_id}/evaluate",
        headers={"Authorization": f"Bearer {generated.raw_key}"},
    )
    assert res_eval.status_code == 200, res_eval.text
    eval_body = res_eval.json()
    assert eval_body["status"] == ActionState.AWAITING_APPROVAL.value
    approval_id = UUID(eval_body["approval"]["id"])
    return approval_id, action_id, action_corr


def _backdate_expiry(approval_id: UUID) -> None:
    now = utc_now()
    with get_session_factory()() as session:
        session.execute(
            update(Approval)
            .where(Approval.id == approval_id)
            .values(
                requested_at=now - timedelta(hours=2),
                expires_at=now - timedelta(minutes=5),
            )
        )
        session.commit()


@pytest.fixture
def approval_env() -> Generator[tuple[TestClient, list[UUID], list[UUID]], None, None]:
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


def test_pending_listing_latest_risk_pagination_and_no_payload_leak(
    approval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = approval_env
    secret_marker = "PAYLOAD_SECRET_DO_NOT_EXPOSE_777"
    appr_1, action_1, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="list-1", secret_marker=secret_marker
    )
    appr_2, _action_2, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="list-2"
    )
    appr_expired, _action_exp, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="list-exp"
    )
    _backdate_expiry(appr_expired)

    # Add a newer RiskAssessment for action_1 to verify DISTINCT ON picks latest without duplicates.
    with get_session_factory()() as session:
        session.add(
            RiskAssessment(
                action_id=action_1,
                risk_score=77,
                risk_level=RiskLevel.HIGH.value,
                reason="Reassessed higher risk.",
                factors={"scoring_version": "rule-v1", "factors": []},
                evaluated_policy_version=1,
                created_at=utc_now() + timedelta(seconds=2),
            )
        )
        session.commit()

    res_page = client.get("/api/v1/approvals/pending?limit=1&offset=0", headers=_reviewer_headers())
    assert res_page.status_code == 200
    body = res_page.json()
    assert body["total"] == 2
    assert len(body["items"]) == 1
    assert secret_marker not in res_page.text
    assert "requested_payload" not in res_page.text
    assert "policy_snapshot" not in res_page.text

    res_all = client.get("/api/v1/approvals/pending?limit=50&offset=0", headers=_reviewer_headers())
    assert res_all.status_code == 200
    ids = [UUID(item["approval_id"]) for item in res_all.json()["items"]]
    assert appr_expired not in ids
    assert set(ids) == {appr_1, appr_2}
    item_1 = next(i for i in res_all.json()["items"] if UUID(i["approval_id"]) == appr_1)
    assert item_1["risk_score"] == 77
    assert item_1["risk_level"] == RiskLevel.HIGH.value


def test_approve_reject_conflicts_audit_and_zero_executions(
    approval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = approval_env
    appr_ok, action_ok, corr_ok = _provision_pending_approval(
        client, agent_ids, policy_ids, label="approve-ok"
    )
    appr_rej, action_rej, corr_rej = _provision_pending_approval(
        client,
        agent_ids,
        policy_ids,
        label="reject-ok",
        approval_reason="Original request reason.",
    )

    # Approve flow
    res_ok = client.post(
        f"/api/v1/approvals/{appr_ok}/approve",
        headers=_reviewer_headers("reviewer-alice", corr_id="corr_http_appr_1"),
        json={"comment": "Looks safe."},
    )
    assert res_ok.status_code == 200
    assert res_ok.headers["X-Correlation-ID"] == "corr_http_appr_1"
    assert res_ok.json()["correlation_id"] == corr_ok
    assert res_ok.json()["approval_status"] == ApprovalStatus.APPROVED.value
    assert res_ok.json()["action_status"] == ActionState.APPROVED.value
    assert res_ok.json()["approver_id"] == "reviewer-alice"
    assert res_ok.json()["comment"] == "Looks safe."

    # Already-approved cannot be rejected or approved again.
    assert (
        client.post(
            f"/api/v1/approvals/{appr_ok}/reject",
            headers=_reviewer_headers(),
            json={"reason": "Too late."},
        ).status_code
        == 409
    )
    assert (
        client.post(f"/api/v1/approvals/{appr_ok}/approve", headers=_reviewer_headers()).status_code
        == 409
    )

    # Reject flow (preserves previous_request_reason in audit event)
    res_rej = client.post(
        f"/api/v1/approvals/{appr_rej}/reject",
        headers=_reviewer_headers("reviewer-bob", corr_id="corr_http_rej_1"),
        json={"reason": "Insufficient verification."},
    )
    assert res_rej.status_code == 200
    assert res_rej.headers["X-Correlation-ID"] == "corr_http_rej_1"
    assert res_rej.json()["correlation_id"] == corr_rej
    assert res_rej.json()["approval_status"] == ApprovalStatus.REJECTED.value
    assert res_rej.json()["action_status"] == ActionState.REJECTED.value

    # Already-rejected cannot be approved.
    assert (
        client.post(
            f"/api/v1/approvals/{appr_rej}/approve", headers=_reviewer_headers()
        ).status_code
        == 409
    )

    # Unknown approval returns 404.
    assert (
        client.post(f"/api/v1/approvals/{uuid4()}/approve", headers=_reviewer_headers()).status_code
        == 404
    )

    with get_session_factory()() as session:
        ok_row = session.get(Approval, appr_ok)
        assert ok_row is not None and ok_row.decided_at is not None
        assert ok_row.decided_at.tzinfo == UTC
        ok_audit = session.execute(
            select(AuditEvent).where(
                AuditEvent.action_id == action_ok,
                AuditEvent.event_type == "approval.approved",
            )
        ).scalar_one()
        assert ok_audit.actor_type == AuditActorType.HUMAN.value
        assert ok_audit.actor_id == "reviewer-alice"
        assert ok_audit.correlation_id == corr_ok
        assert ok_audit.event_data["comment"] == "Looks safe."

        rej_audit = session.execute(
            select(AuditEvent).where(
                AuditEvent.action_id == action_rej,
                AuditEvent.event_type == "approval.rejected",
            )
        ).scalar_one()
        assert rej_audit.actor_type == AuditActorType.HUMAN.value
        assert rej_audit.actor_id == "reviewer-bob"
        assert rej_audit.correlation_id == corr_rej
        assert rej_audit.event_data["previous_request_reason"] == "Original request reason."
        assert rej_audit.event_data["rejection_reason"] == "Insufficient verification."

        assert session.execute(select(func.count(Execution.id))).scalar_one() == 0
        assert session.execute(select(func.count(ExecutionAttempt.id))).scalar_one() == 0


def test_opportunistic_expiry_and_batch_sweep_and_state_conflict(
    approval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    client, agent_ids, policy_ids = approval_env
    appr_opp, action_opp, corr_opp = _provision_pending_approval(
        client, agent_ids, policy_ids, label="exp-opp"
    )
    appr_sweep_1, action_sweep_1, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="exp-s1"
    )
    appr_sweep_2, _action_sweep_2, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="exp-s2"
    )
    appr_live, action_live, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="exp-live"
    )
    appr_bad_state, action_bad_state, _ = _provision_pending_approval(
        client, agent_ids, policy_ids, label="bad-state"
    )
    _backdate_expiry(appr_opp)
    _backdate_expiry(appr_sweep_1)
    _backdate_expiry(appr_sweep_2)

    # Corrupt parent action state to verify 409 APPROVAL_ACTION_STATE_CONFLICT.
    with get_session_factory()() as session:
        session.execute(
            update(ActionRequest)
            .where(ActionRequest.id == action_bad_state)
            .values(status=ActionState.REJECTED.value)
        )
        session.commit()

    res_bad = client.post(
        f"/api/v1/approvals/{appr_bad_state}/approve", headers=_reviewer_headers()
    )
    assert res_bad.status_code == 409
    assert res_bad.json()["error"]["code"] == "APPROVAL_ACTION_STATE_CONFLICT"

    # Opportunistic expiry commits EXPIRED + ESCALATED before returning 409.
    res_opp = client.post(f"/api/v1/approvals/{appr_opp}/approve", headers=_reviewer_headers())
    assert res_opp.status_code == 409
    assert res_opp.json()["error"]["code"] == "APPROVAL_EXPIRED"

    with get_session_factory()() as session:
        opp_appr = session.get(Approval, appr_opp)
        opp_act = session.get(ActionRequest, action_opp)
        assert opp_appr is not None and opp_appr.status == ApprovalStatus.EXPIRED.value
        assert opp_act is not None and opp_act.status == ActionState.ESCALATED.value
        opp_audit = session.execute(
            select(AuditEvent).where(
                AuditEvent.action_id == action_opp,
                AuditEvent.event_type == "approval.expired",
            )
        ).scalar_one()
        assert opp_audit.actor_type == AuditActorType.SYSTEM.value
        assert opp_audit.actor_id == "approval-manager"
        assert opp_audit.correlation_id == corr_opp
        assert opp_audit.event_data["trigger"] == "decision_attempt"

    # Batch sweep respects limit=1 and leaves non-expired approval intact.
    res_sweep = client.post("/api/v1/approvals/expire?limit=1", headers=_reviewer_headers())
    assert res_sweep.status_code == 200
    assert res_sweep.json()["expired_count"] == 1

    res_sweep_2 = client.post("/api/v1/approvals/expire?limit=10", headers=_reviewer_headers())
    assert res_sweep_2.status_code == 200
    assert res_sweep_2.json()["expired_count"] == 1

    with get_session_factory()() as session:
        live_appr = session.get(Approval, appr_live)
        live_act = session.get(ActionRequest, action_live)
        assert live_appr is not None and live_appr.status == ApprovalStatus.PENDING.value
        assert live_act is not None and live_act.status == ActionState.AWAITING_APPROVAL.value
        s1 = session.get(Approval, appr_sweep_1)
        s1_act = session.get(ActionRequest, action_sweep_1)
        assert s1 is not None and s1.status == ApprovalStatus.EXPIRED.value
        assert s1_act is not None and s1_act.status == ActionState.ESCALATED.value


def test_concurrency_races_on_real_postgresql(
    approval_env: tuple[TestClient, list[UUID], list[UUID]],
) -> None:
    """Exercise all 3 mandatory concurrency races using real PostgreSQL FOR UPDATE locks."""
    client, agent_ids, policy_ids = approval_env

    # Scenario A: Two reviewers approve simultaneously.
    appr_a, action_a, _ = _provision_pending_approval(client, agent_ids, policy_ids, label="race-a")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results_a = list(
            pool.map(
                lambda who: (
                    client.post(
                        f"/api/v1/approvals/{appr_a}/approve", headers=_reviewer_headers(who)
                    ).status_code
                ),
                ("reviewer-1", "reviewer-2"),
            )
        )
    assert sorted(results_a) == [200, 409]
    with get_session_factory()() as session:
        assert session.get(Approval, appr_a).status == ApprovalStatus.APPROVED.value
        assert session.get(ActionRequest, action_a).status == ActionState.APPROVED.value
        assert (
            session.execute(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.action_id == action_a,
                    AuditEvent.event_type == "approval.approved",
                )
            ).scalar_one()
            == 1
        )

    # Scenario B: Approve and reject simultaneously.
    appr_b, action_b, _ = _provision_pending_approval(client, agent_ids, policy_ids, label="race-b")

    def _call_b(kind: str) -> int:
        if kind == "approve":
            return client.post(
                f"/api/v1/approvals/{appr_b}/approve", headers=_reviewer_headers("reviewer-app")
            ).status_code
        return client.post(
            f"/api/v1/approvals/{appr_b}/reject",
            headers=_reviewer_headers("reviewer-rej"),
            json={"reason": "Concurrent reject."},
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results_b = list(pool.map(_call_b, ("approve", "reject")))
    assert sorted(results_b) == [200, 409]
    with get_session_factory()() as session:
        ab = session.get(Approval, appr_b)
        act_b = session.get(ActionRequest, action_b)
        assert ab.status in (ApprovalStatus.APPROVED.value, ApprovalStatus.REJECTED.value)
        assert act_b.status == ab.status
        human_audits = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action_id == action_b,
                AuditEvent.event_type.in_(("approval.approved", "approval.rejected")),
            )
        ).scalar_one()
        assert human_audits == 1

    # Scenario C: Expiry sweep races with reviewer approval on an overdue approval.
    appr_c, action_c, _ = _provision_pending_approval(client, agent_ids, policy_ids, label="race-c")
    _backdate_expiry(appr_c)

    def _call_c(kind: str) -> int:
        if kind == "approve":
            return client.post(
                f"/api/v1/approvals/{appr_c}/approve", headers=_reviewer_headers("reviewer-c")
            ).status_code
        return client.post(
            "/api/v1/approvals/expire?limit=10", headers=_reviewer_headers("reviewer-sweep")
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results_c = list(pool.map(_call_c, ("approve", "expire")))
    assert set(results_c).issubset({200, 409})
    with get_session_factory()() as session:
        ac = session.get(Approval, appr_c)
        act_c = session.get(ActionRequest, action_c)
        assert ac.status == ApprovalStatus.EXPIRED.value
        assert act_c.status == ActionState.ESCALATED.value
        assert (
            session.execute(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.action_id == action_c,
                    AuditEvent.event_type == "approval.approved",
                )
            ).scalar_one()
            == 0
        )
        assert (
            session.execute(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.action_id == action_c,
                    AuditEvent.event_type == "approval.expired",
                )
            ).scalar_one()
            == 1
        )
        assert session.execute(select(func.count(Execution.id))).scalar_one() == 0
        assert session.execute(select(func.count(ExecutionAttempt.id))).scalar_one() == 0


def test_audit_failure_rolls_back_approve_and_reject_atomically(
    approval_env: tuple[TestClient, list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client, agent_ids, policy_ids = approval_env
    appr_id, action_id, _ = _provision_pending_approval(
        client,
        agent_ids,
        policy_ids,
        label="rollback-rej",
        approval_reason="Keep original reason.",
    )

    def _boom(*_args, **_kwargs):
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr(AuditRepository, "append", _boom)

    res_app = client.post(f"/api/v1/approvals/{appr_id}/approve", headers=_reviewer_headers())
    assert res_app.status_code == 500
    res_rej = client.post(
        f"/api/v1/approvals/{appr_id}/reject",
        headers=_reviewer_headers(),
        json={"reason": "Should not persist."},
    )
    assert res_rej.status_code == 500

    with get_session_factory()() as session:
        appr = session.get(Approval, appr_id)
        act = session.get(ActionRequest, action_id)
        assert appr is not None
        assert appr.status == ApprovalStatus.PENDING.value
        assert appr.decided_at is None
        assert appr.approver_id is None
        assert appr.reason == "Keep original reason."
        assert act is not None
        assert act.status == ActionState.AWAITING_APPROVAL.value
        decision_audits = session.execute(
            select(func.count(AuditEvent.id)).where(
                AuditEvent.action_id == action_id,
                AuditEvent.event_type.in_(
                    ("approval.approved", "approval.rejected", "approval.expired")
                ),
            )
        ).scalar_one()
        assert decision_audits == 0
