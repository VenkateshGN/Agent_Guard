"""Security tests verifying strict cross-agent authorization and tenant isolation."""

from __future__ import annotations

from collections.abc import Generator
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from app.db.session import get_engine
from app.main import create_app
from tests.integration.test_gateway_api import (
    _auth_headers,
    _cleanup_agents,
    _provision_agent_with_key,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def tenant_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
    """Yield a TestClient with live PostgreSQL and clean up created agents afterwards."""
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable for security tests: {exc.__class__.__name__}")

    created: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, created
    finally:
        _cleanup_agents(created)


def test_cross_agent_isolation_across_get_list_filters_and_spoofing(
    tenant_env: tuple[TestClient, list[UUID]],
) -> None:
    """Agent A cannot read, discover, filter, or spoof Agent B's actions."""
    client, created = tenant_env
    agent_a, _, key_a = _provision_agent_with_key(label="iso-a")
    agent_b, _, key_b = _provision_agent_with_key(label="iso-b")
    created.extend([agent_a.id, agent_b.id])

    # Agent B submits a private action.
    create_b = client.post(
        "/api/v1/actions",
        json={
            "action_type": "payment.payout",
            "name": "Agent B confidential payout",
            "requested_payload": {"beneficiary": "acct_secret_b", "amount": 900},
        },
        headers=_auth_headers(key_b, idem_key="b-idem-1", corr_id="corr-secret-b"),
    )
    assert create_b.status_code == 201
    action_b_id = create_b.json()["id"]

    # 1. Agent A cannot retrieve Agent B's action (returns exact same 404 shape as nonexistent).
    foreign_resp = client.get(f"/api/v1/actions/{action_b_id}", headers=_auth_headers(key_a))
    missing_resp = client.get(f"/api/v1/actions/{uuid4()}", headers=_auth_headers(key_a))
    assert foreign_resp.status_code == 404
    assert missing_resp.status_code == 404
    assert foreign_resp.json()["error"]["code"] == missing_resp.json()["error"]["code"]
    assert foreign_resp.json()["error"]["message"] == missing_resp.json()["error"]["message"]
    assert "acct_secret_b" not in foreign_resp.text

    # 2. Agent A cannot discover Agent B's action through list filters or pagination.
    for query in (
        "/api/v1/actions",
        "/api/v1/actions?action_type=payment.payout",
        "/api/v1/actions?status=RECEIVED",
        "/api/v1/actions?correlation_id=corr-secret-b",
        f"/api/v1/actions?agent_id={agent_b.id}",
        "/api/v1/actions?limit=100&offset=0",
    ):
        resp = client.get(query, headers=_auth_headers(key_a))
        assert resp.status_code == 200
        assert resp.json()["total"] == 0
        assert resp.json()["items"] == []
        assert action_b_id not in resp.text

    # 3. Agent A cannot submit an action impersonating Agent B via body fields.
    spoof = client.post(
        "/api/v1/actions",
        json={
            "action_type": "payment.payout",
            "name": "Spoof attempt",
            "agent_id": str(agent_b.id),
        },
        headers=_auth_headers(key_a, idem_key="spoof-1"),
    )
    assert spoof.status_code == 422
    assert spoof.json()["error"]["code"] == "VALIDATION_ERROR"
    assert str(agent_b.id) not in spoof.text

    # 4. Invalid UUID path parameter is rejected cleanly.
    bad_uuid = client.get("/api/v1/actions/not-a-uuid", headers=_auth_headers(key_a))
    assert bad_uuid.status_code == 422
    assert bad_uuid.json()["error"]["code"] == "VALIDATION_ERROR"
