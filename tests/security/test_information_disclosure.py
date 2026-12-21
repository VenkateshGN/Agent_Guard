"""Security tests verifying zero secret/internal leakage across all error codes and logs."""

from __future__ import annotations

import logging
from collections.abc import Generator
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.db.session import get_engine
from app.main import create_app
from app.modules.gateway.service import GatewayService
from tests.integration.test_gateway_api import (
    _auth_headers,
    _cleanup_agents,
    _provision_agent_with_key,
)

pytestmark = pytest.mark.integration

_FORBIDDEN_SNIPPETS = (
    "traceback",
    'file "c:',
    "select ",
    "insert into",
    "sqlalchemy",
    "psycopg",
    "postgresql+psycopg://",
)


@pytest.fixture
def info_env() -> Generator[tuple[TestClient, list[UUID]], None, None]:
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
        with TestClient(app, raise_server_exceptions=False) as client:
            yield client, created
    finally:
        _cleanup_agents(created)


def _assert_clean_error_response(resp, expected_status: int, secrets: tuple[str, ...]) -> None:
    assert resp.status_code == expected_status
    assert resp.headers.get("X-Correlation-ID")
    body = resp.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "correlation_id", "details"}
    assert body["error"]["correlation_id"] == resp.headers["X-Correlation-ID"]
    lower = resp.text.lower()
    for snippet in _FORBIDDEN_SNIPPETS:
        assert snippet not in lower, f"Leaked internal snippet {snippet!r} in {resp.text}"
    for secret in secrets:
        assert secret not in resp.text, "Leaked secret value in error response"


def test_all_error_status_codes_and_http_controls_leak_nothing(
    info_env: tuple[TestClient, list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify 400, 401, 403, 404, 405, 409, 422, and 500 leak no internals or credentials."""
    client, created = info_env
    caplog.set_level(logging.DEBUG)

    active, key_row, active_raw = _provision_agent_with_key(label="leak-a")
    suspended, _, susp_raw = _provision_agent_with_key(label="leak-s")
    from app.core.enums import AgentStatus
    from app.db.models import Agent
    from app.db.session import get_session_factory

    with get_session_factory()() as session:
        row = session.get(Agent, suspended.id)
        assert row is not None
        row.status = AgentStatus.SUSPENDED.value
        session.commit()
    created.extend([active.id, suspended.id])

    settings = get_settings()
    secrets = (
        active_raw,
        susp_raw,
        key_row.key_hash,
        settings.api_key_pepper.get_secret_value(),
        settings.database_url.get_secret_value(),
    )

    # 400 malformed JSON
    r400 = client.post(
        "/api/v1/actions",
        content="{not json",
        headers={**_auth_headers(active_raw, idem_key="k400"), "Content-Type": "application/json"},
    )
    _assert_clean_error_response(r400, 400, secrets)

    # 401 invalid credentials
    r401 = client.get("/api/v1/agents/me")
    _assert_clean_error_response(r401, 401, secrets)

    # 403 suspended agent
    r403 = client.get("/api/v1/agents/me", headers=_auth_headers(susp_raw))
    _assert_clean_error_response(r403, 403, secrets)

    # 404 missing action
    r404 = client.get(
        "/api/v1/actions/00000000-0000-0000-0000-000000000000",
        headers=_auth_headers(active_raw),
    )
    _assert_clean_error_response(r404, 404, secrets)

    # 405 method restriction
    r405 = client.delete("/api/v1/actions", headers=_auth_headers(active_raw))
    _assert_clean_error_response(r405, 405, secrets)

    # 409 idempotency conflict
    ok = client.post(
        "/api/v1/actions",
        json={"action_type": "order.cancel", "name": "Original"},
        headers=_auth_headers(active_raw, idem_key="idem-leak-409"),
    )
    assert ok.status_code == 201
    r409 = client.post(
        "/api/v1/actions",
        json={"action_type": "order.cancel", "name": "Changed"},
        headers=_auth_headers(active_raw, idem_key="idem-leak-409"),
    )
    _assert_clean_error_response(r409, 409, secrets)

    # 422 validation error
    r422 = client.post(
        "/api/v1/actions",
        json={"action_type": "BAD", "name": ""},
        headers=_auth_headers(active_raw, idem_key="idem-leak-422"),
    )
    _assert_clean_error_response(r422, 422, secrets)

    # 500 unexpected server exception
    def boom(self, *args, **kwargs):  # noqa: ARG001
        raise RuntimeError(f"SELECT password FROM secrets WHERE key={active_raw}")

    monkeypatch.setattr(GatewayService, "get_action", boom)
    r500 = client.get(
        "/api/v1/actions/00000000-0000-0000-0000-000000000000",
        headers=_auth_headers(active_raw),
    )
    _assert_clean_error_response(r500, 500, secrets)

    # No CORS wildcard header present.
    assert "access-control-allow-origin" not in {k.lower() for k in ok.headers}

    # No secret values leaked into logs.
    for secret in secrets:
        assert secret not in caplog.text
