"""Security tests for idempotency abuse, cross-agent keys, and concurrent conflicts."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.db.models import ActionRequest, AuditEvent
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from tests.integration.test_gateway_api import (
    _auth_headers,
    _cleanup_agents,
    _provision_agent_with_key,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def idem_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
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


def test_idempotency_key_scoped_per_agent_and_rejects_bad_keys(
    idem_env: tuple[TestClient, list[UUID]],
) -> None:
    """Same idempotency key works independently across agents; blank/oversized keys fail."""
    client, created = idem_env
    agent_a, _, key_a = _provision_agent_with_key(label="idem-a")
    agent_b, _, key_b = _provision_agent_with_key(label="idem-b")
    created.extend([agent_a.id, agent_b.id])

    shared_key = "shared-key:2026_12-21.v1+test/ok"
    body_a = {"action_type": "payment.refund", "name": "Agent A refund"}
    body_b = {"action_type": "order.cancel", "name": "Agent B cancel"}

    resp_a = client.post(
        "/api/v1/actions",
        json=body_a,
        headers=_auth_headers(key_a, idem_key=shared_key, corr_id="corr-shared-a"),
    )
    resp_b = client.post(
        "/api/v1/actions",
        json=body_b,
        headers=_auth_headers(key_b, idem_key=shared_key, corr_id="corr-shared-b"),
    )
    assert resp_a.status_code == 201
    assert resp_b.status_code == 201
    assert resp_a.json()["id"] != resp_b.json()["id"]
    assert resp_a.json()["correlation_id"] == "corr-shared-a"
    assert resp_b.json()["correlation_id"] == "corr-shared-b"

    # Blank, missing, and oversized idempotency keys are rejected.
    for bad_key in ("", "   ", "k" * 256):
        resp = client.post(
            "/api/v1/actions",
            json=body_a,
            headers=_auth_headers(key_a, idem_key=bad_key),
        )
        assert resp.status_code == 422
    missing_key = client.post("/api/v1/actions", json=body_a, headers=_auth_headers(key_a))
    assert missing_key.status_code == 422

    # Duplicate Idempotency-Key headers (identical or conflicting) must be rejected without echo.
    for dup_values in (
        ("dup-secret-key-1", "dup-secret-key-1"),
        ("dup-secret-key-a", "dup-secret-key-b"),
    ):
        dup_headers = [
            ("Authorization", f"Bearer {key_a}"),
            ("Idempotency-Key", dup_values[0]),
            ("Idempotency-Key", dup_values[1]),
        ]
        dup_resp = client.post("/api/v1/actions", json=body_a, headers=dup_headers)
        assert dup_resp.status_code == 422
        assert dup_resp.json()["error"]["code"] == "VALIDATION_ERROR"
        assert dup_resp.json()["error"]["message"] == (
            "Multiple Idempotency-Key headers are not allowed."
        )
        assert dup_values[0] not in dup_resp.text
        assert dup_values[1] not in dup_resp.text
        assert dup_resp.headers.get("X-Correlation-ID")

    # Confirm none of the rejected duplicate/bad submissions created extra records.
    with get_session_factory()() as session:
        agent_a_actions = list(
            session.execute(select(ActionRequest).where(ActionRequest.agent_id == agent_a.id))
            .scalars()
            .all()
        )
        assert len(agent_a_actions) == 1


def test_concurrent_conflicting_requests_allow_exactly_one_and_conflict_other(
    idem_env: tuple[TestClient, list[UUID]],
) -> None:
    """Two simultaneous requests with same key and different payloads yield one 201 and one 409."""
    client, created = idem_env
    agent, _, raw_key = _provision_agent_with_key(label="idem-conflict-conc")
    created.append(agent.id)

    payloads = [
        {"action_type": "payment.refund", "name": "Refund 10", "requested_payload": {"amount": 10}},
        {"action_type": "payment.refund", "name": "Refund 99", "requested_payload": {"amount": 99}},
    ]

    def submit(payload: dict):
        return client.post(
            "/api/v1/actions",
            json=payload,
            headers=_auth_headers(raw_key, idem_key="idem-race-conflict"),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = [f.result() for f in [pool.submit(submit, p) for p in payloads]]

    assert sorted(r.status_code for r in responses) == [201, 409]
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
