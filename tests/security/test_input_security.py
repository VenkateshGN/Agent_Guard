"""Security tests for input validation, JSON depth, byte bounds, and auth ordering."""

from __future__ import annotations

from collections.abc import Generator
from uuid import UUID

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
def input_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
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


def test_input_injection_bounds_and_malformed_json(
    input_env: tuple[TestClient, list[UUID]],
) -> None:
    """Reject spoofed fields, oversized payloads, invalid filters, and malformed JSON safely."""
    client, created = input_env
    agent, _, raw_key = _provision_agent_with_key(label="inp")
    created.append(agent.id)
    secret_marker = "SUPER_SECRET_SHOULD_NOT_ECHO"

    # Spoofed governance fields.
    for field in ("agent_id", "status", "policy_snapshot", "unexpected_field"):
        resp = client.post(
            "/api/v1/actions",
            json={"action_type": "order.cancel", "name": "Test", field: secret_marker},
            headers=_auth_headers(raw_key, idem_key=f"idem-inj-{field}"),
        )
        assert resp.status_code == 422
        assert secret_marker not in resp.text

    # Empty action name & extremely long strings.
    for body in (
        {"action_type": "order.cancel", "name": "   "},
        {"action_type": "order.cancel", "name": "x" * 161},
        {"action_type": "order.cancel", "name": "ok", "description": "d" * 2001},
        {"action_type": "INVALID;DROP TABLE", "name": "bad type"},
        {"action_type": "order.cancel", "name": "big", "requested_payload": {"x": "🚀" * 17_000}},
        {"action_type": "order.cancel", "name": "big-ctx", "context": {"x": "a" * 17_000}},
    ):
        resp = client.post(
            "/api/v1/actions",
            json=body,
            headers=_auth_headers(raw_key, idem_key=f"idem-bad-{abs(hash(str(body)[:20]))}"),
        )
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # Malformed JSON & non-finite JSON numbers.
    for raw_body in (
        '{"action_type": "a", "name": "b", "secret": "' + secret_marker,
        '{"amount": NaN}',
    ):
        resp = client.post(
            "/api/v1/actions",
            content=raw_body,
            headers={
                **_auth_headers(raw_key, idem_key="idem-raw"),
                "Content-Type": "application/json",
            },
        )
        assert resp.status_code in (400, 422)
        assert secret_marker not in resp.text
        assert resp.headers.get("X-Correlation-ID")

    # Deeply nested JSON must fail with 422 validation error, NOT RecursionError 500!
    nested = '{"a":' * 400 + "1" + "}" * 400
    deep_body = f'{{"action_type":"order.cancel","name":"deep","requested_payload":{nested}}}'
    deep_resp = client.post(
        "/api/v1/actions",
        content=deep_body,
        headers={
            **_auth_headers(raw_key, idem_key="idem-deep"),
            "Content-Type": "application/json",
        },
    )
    assert deep_resp.status_code == 422, f"Expected 422 for deep JSON, got {deep_resp.status_code}"
    assert deep_resp.json()["error"]["code"] == "VALIDATION_ERROR"

    # Invalid correlation ID header (must not echo malformed header value).
    bad_corr = client.get(
        "/api/v1/agents/me",
        headers=_auth_headers(raw_key, corr_id="bad header;injected"),
    )
    assert bad_corr.status_code == 422
    assert "bad header;injected" not in bad_corr.headers.get("X-Correlation-ID", "")
    assert "bad header;injected" not in bad_corr.text

    # Invalid pagination & unsupported filters.
    for query in (
        "/api/v1/actions?limit=0",
        "/api/v1/actions?limit=101",
        "/api/v1/actions?offset=-1",
        "/api/v1/actions?status=NOT_A_STATE",
        "/api/v1/actions?action_type=UPPER_BAD",
        "/api/v1/actions?correlation_id=bad%20corr",
    ):
        resp = client.get(query, headers=_auth_headers(raw_key))
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "VALIDATION_ERROR"


def test_unauthenticated_invalid_body_still_rejected_with_401(
    input_env: tuple[TestClient, list[UUID]],
) -> None:
    """Authentication should run before body schema validation on POST /api/v1/actions."""
    client, _ = input_env
    resp = client.post(
        "/api/v1/actions",
        json={"action_type": "INVALID", "name": ""},
    )
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "INVALID_API_KEY"
