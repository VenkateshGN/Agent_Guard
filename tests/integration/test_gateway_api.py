"""Live PostgreSQL integration tests for the Week 2 Step 2C Agent Integration Gateway API."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import AgentEnvironment, AgentStatus
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import ActionRequest, Agent, AgentAPIKey, AuditEvent
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from app.modules.audit.repository import AuditRepository

pytestmark = pytest.mark.integration


def _cleanup_agents(agent_ids: list[UUID]) -> None:
    """Remove rows created during committed HTTP integration tests (test-only teardown)."""
    if not agent_ids:
        return
    with get_session_factory()() as session:
        action_ids = list(
            session.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
            .scalars()
            .all()
        )
        if action_ids:
            session.execute(delete(AuditEvent).where(AuditEvent.action_id.in_(action_ids)))
        session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
        if action_ids:
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


def _provision_agent_with_key(
    *,
    status: AgentStatus = AgentStatus.ACTIVE,
    revoked: bool = False,
    expired: bool = False,
    label: str = "gw",
) -> tuple[Agent, AgentAPIKey, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    now = utc_now()
    created_at = now - timedelta(days=10)

    agent = Agent(
        name=f"{label}-{uuid4().hex[:10]}",
        description="Gateway integration test agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=status.value,
    )
    api_key = AgentAPIKey(
        agent=agent,
        name=f"key-{label}",
        key_prefix=generated.key_prefix,
        key_hash=generated.key_hash,
        hash_algorithm=generated.hash_algorithm,
        created_at=created_at,
        expires_at=now - timedelta(hours=1) if expired else now + timedelta(days=30),
        revoked_at=now - timedelta(minutes=5) if revoked else None,
    )
    with get_session_factory()() as session:
        session.add_all([agent, api_key])
        session.commit()
        session.refresh(agent)
        session.refresh(api_key)
    return agent, api_key, generated.raw_key


@pytest.fixture
def gateway_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
    """Ensure PostgreSQL is live, yield a TestClient, and clean up all test agents afterwards."""
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for integration tests: {exc.__class__.__name__}")

    created_agent_ids: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, created_agent_ids
    finally:
        _cleanup_agents(created_agent_ids)


def _auth_headers(raw_key: str, *, idem_key: str | None = None, corr_id: str | None = None):
    headers = {"Authorization": f"Bearer {raw_key}"}
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    if corr_id is not None:
        headers["X-Correlation-ID"] = corr_id
    return headers


def test_authentication_states_and_agents_me(
    gateway_env: tuple[TestClient, list[UUID]],
) -> None:
    """Verify 401/403 authentication cases and safe public output of GET /api/v1/agents/me."""
    client, created = gateway_env
    active_agent, _, active_key = _provision_agent_with_key(label="active")
    expired_agent, _, expired_key = _provision_agent_with_key(expired=True, label="expired")
    revoked_agent, _, revoked_key = _provision_agent_with_key(revoked=True, label="revoked")
    suspended_agent, _, suspended_key = _provision_agent_with_key(
        status=AgentStatus.SUSPENDED,
        label="suspended",
    )
    created.extend([active_agent.id, expired_agent.id, revoked_agent.id, suspended_agent.id])

    # Missing, malformed, unknown, expired, and revoked keys all yield the same 401 message.
    bad_responses = [
        client.get("/api/v1/agents/me"),
        client.get("/api/v1/agents/me", headers={"Authorization": "Basic abc123"}),
        client.get(
            "/api/v1/agents/me",
            headers={"Authorization": f"Bearer ag_dev_000000000.{'Z' * 43}"},
        ),
        client.get("/api/v1/agents/me", headers=_auth_headers(expired_key)),
        client.get("/api/v1/agents/me", headers=_auth_headers(revoked_key)),
    ]
    for resp in bad_responses:
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "INVALID_API_KEY"
        assert resp.json()["error"]["message"] == "Invalid or expired API key."
        assert resp.headers.get("X-Correlation-ID")

    # Valid key for a suspended agent returns 403.
    susp_resp = client.get("/api/v1/agents/me", headers=_auth_headers(suspended_key))
    assert susp_resp.status_code == 403
    assert susp_resp.json()["error"]["code"] == "AGENT_NOT_ACTIVE"

    # Valid active agent succeeds and never exposes raw key, hash, or pepper.
    me_resp = client.get(
        "/api/v1/agents/me",
        headers=_auth_headers(active_key, corr_id="corr-me-1"),
    )
    assert me_resp.status_code == 200
    assert me_resp.headers["X-Correlation-ID"] == "corr-me-1"
    body = me_resp.json()
    assert body["id"] == str(active_agent.id)
    assert body["status"] == "ACTIVE"
    assert body["api_key"]["last_used_at"] is not None
    assert active_key not in me_resp.text
    assert "key_hash" not in me_resp.text
    assert get_settings().api_key_pepper.get_secret_value() not in me_resp.text


def test_submit_replay_conflict_and_safe_audit_event(
    gateway_env: tuple[TestClient, list[UUID]],
) -> None:
    """New submit -> 201 + audit, matching replay -> 200 + no dup, mismatch -> 409."""
    client, created = gateway_env
    agent, _, raw_key = _provision_agent_with_key(label="idem")
    created.append(agent.id)

    payload = {
        "action_type": "payment.refund",
        "name": "Refund order #42",
        "description": "Damaged goods",
        "requested_payload": {"order_id": "ord_42", "amount": 100.0, "currency": "USD"},
        "context": {"channel": "support"},
    }
    first = client.post(
        "/api/v1/actions",
        json=payload,
        headers=_auth_headers(raw_key, idem_key="idem-42", corr_id="corr-orig-42"),
    )
    assert first.status_code == 201
    assert first.headers["X-Correlation-ID"] == "corr-orig-42"
    first_body = first.json()
    assert first_body["status"] == "RECEIVED"
    assert first_body["correlation_id"] == "corr-orig-42"
    assert first_body["idempotent_replay"] is False
    assert "policy_snapshot" not in first_body

    # Matching replay with reordered JSON keys & 100 instead of 100.0 and a new correlation header.
    replay_payload = {
        "action_type": "payment.refund",
        "name": "Refund order #42",
        "description": "Damaged goods",
        "requested_payload": {"currency": "USD", "amount": 100, "order_id": "ord_42"},
        "context": {"channel": "support"},
    }
    replay = client.post(
        "/api/v1/actions",
        json=replay_payload,
        headers=_auth_headers(raw_key, idem_key="idem-42", corr_id="corr-retry-99"),
    )
    assert replay.status_code == 200
    assert replay.headers["Idempotent-Replay"] == "true"
    assert replay.headers["X-Correlation-ID"] == "corr-orig-42"
    replay_body = replay.json()
    assert replay_body["id"] == first_body["id"]
    assert replay_body["correlation_id"] == "corr-orig-42"
    assert replay_body["idempotent_replay"] is True

    # Mismatched replay returns 409 Conflict.
    conflict_payload = {**payload, "requested_payload": {"order_id": "ord_42", "amount": 120}}
    conflict = client.post(
        "/api/v1/actions",
        json=conflict_payload,
        headers=_auth_headers(raw_key, idem_key="idem-42"),
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "IDEMPOTENCY_KEY_CONFLICT"

    # Confirm exactly 1 ActionRequest and 1 safe AuditEvent exist.
    with get_session_factory()() as session:
        actions = list(
            session.execute(select(ActionRequest).where(ActionRequest.agent_id == agent.id))
            .scalars()
            .all()
        )
        audits = list(
            session.execute(select(AuditEvent).where(AuditEvent.agent_id == agent.id))
            .scalars()
            .all()
        )
        assert len(actions) == 1
        assert len(audits) == 1
        audit = audits[0]
        assert audit.event_type == "action.received"
        assert audit.actor_type == "AGENT"
        assert audit.action_id == actions[0].id
        assert audit.correlation_id == "corr-orig-42"
        # Audit event must not leak raw payload, caller idempotency key, or API key.
        audit_text = f"{audit.description} {audit.event_data}"
        assert "ord_42" not in audit_text
        assert "idem-42" not in audit_text
        assert raw_key not in audit_text


def test_retrieval_cross_agent_isolation_pagination_and_filtering(
    gateway_env: tuple[TestClient, list[UUID]],
) -> None:
    """Agents only see their own actions; foreign action_id returns 404; list filters work."""
    client, created = gateway_env
    agent_a, _, key_a = _provision_agent_with_key(label="agenta")
    agent_b, _, key_b = _provision_agent_with_key(label="agentb")
    created.extend([agent_a.id, agent_b.id])

    created_ids: list[str] = []
    for idx, (atype, corr) in enumerate(
        [
            ("order.cancel", "corr-list-1"),
            ("payment.refund", "corr-list-2"),
            ("order.cancel", "corr-list-3"),
        ]
    ):
        resp = client.post(
            "/api/v1/actions",
            json={"action_type": atype, "name": f"Action {idx}"},
            headers=_auth_headers(key_a, idem_key=f"idem-a-{idx}", corr_id=corr),
        )
        assert resp.status_code == 201
        created_ids.append(resp.json()["id"])

    # Agent A can retrieve its own action.
    get_own = client.get(f"/api/v1/actions/{created_ids[0]}", headers=_auth_headers(key_a))
    assert get_own.status_code == 200
    assert get_own.json()["id"] == created_ids[0]

    # Agent B receives 404 for Agent A's action and for nonexistent UUIDs.
    get_other = client.get(f"/api/v1/actions/{created_ids[0]}", headers=_auth_headers(key_b))
    assert get_other.status_code == 404
    assert get_other.json()["error"]["code"] == "ACTION_NOT_FOUND"
    get_missing = client.get(f"/api/v1/actions/{uuid4()}", headers=_auth_headers(key_b))
    assert get_missing.status_code == 404

    # Agent B list is empty.
    list_b = client.get("/api/v1/actions", headers=_auth_headers(key_b))
    assert list_b.status_code == 200
    assert list_b.json()["total"] == 0
    assert list_b.json()["items"] == []

    # Agent A pagination & filters.
    page = client.get("/api/v1/actions?limit=2&offset=0", headers=_auth_headers(key_a))
    assert page.status_code == 200
    assert page.json()["total"] == 3
    assert len(page.json()["items"]) == 2

    filtered_type = client.get(
        "/api/v1/actions?action_type=order.cancel&status=RECEIVED",
        headers=_auth_headers(key_a),
    )
    assert filtered_type.status_code == 200
    assert filtered_type.json()["total"] == 2

    filtered_corr = client.get(
        "/api/v1/actions?correlation_id=corr-list-2",
        headers=_auth_headers(key_a),
    )
    assert filtered_corr.status_code == 200
    assert filtered_corr.json()["total"] == 1
    assert filtered_corr.json()["items"][0]["id"] == created_ids[1]


def test_atomic_rollback_when_audit_insert_fails(
    gateway_env: tuple[TestClient, list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If AuditEvent insertion fails, the ActionRequest insert is rolled back atomically."""
    client, created = gateway_env
    agent, _, raw_key = _provision_agent_with_key(label="atomic")
    created.append(agent.id)

    def fail_append(self, session: Session, **kwargs) -> None:  # noqa: ARG001
        raise SQLAlchemyError("simulated audit failure")

    monkeypatch.setattr(AuditRepository, "append", fail_append)

    resp = client.post(
        "/api/v1/actions",
        json={"action_type": "order.cancel", "name": "Must rollback"},
        headers=_auth_headers(raw_key, idem_key="idem-rollback"),
    )
    assert resp.status_code == 500
    assert resp.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "simulated audit failure" not in resp.text

    with get_session_factory()() as session:
        count = len(
            session.execute(select(ActionRequest).where(ActionRequest.agent_id == agent.id))
            .scalars()
            .all()
        )
        assert count == 0


def test_concurrent_duplicate_submissions_produce_single_action_and_audit(
    gateway_env: tuple[TestClient, list[UUID]],
) -> None:
    """Two simultaneous identical submissions yield one 201, one 200 replay, 1 action, 1 audit."""
    client, created = gateway_env
    agent, _, raw_key = _provision_agent_with_key(label="conc")
    created.append(agent.id)

    payload = {
        "action_type": "inventory.reserve",
        "name": "Reserve SKU-99",
        "requested_payload": {"sku": "SKU-99", "qty": 2},
    }

    def send_once(corr_id: str):
        return client.post(
            "/api/v1/actions",
            json=payload,
            headers=_auth_headers(raw_key, idem_key="idem-conc-99", corr_id=corr_id),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(send_once, f"corr-conc-{i}") for i in range(2)]
        responses = [f.result() for f in futures]

    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200, 201]
    assert responses[0].json()["id"] == responses[1].json()["id"]
    assert responses[0].json()["correlation_id"] == responses[1].json()["correlation_id"]

    with get_session_factory()() as session:
        actions = list(
            session.execute(select(ActionRequest).where(ActionRequest.agent_id == agent.id))
            .scalars()
            .all()
        )
        audits = list(
            session.execute(select(AuditEvent).where(AuditEvent.agent_id == agent.id))
            .scalars()
            .all()
        )
        assert len(actions) == 1
        assert len(audits) == 1
