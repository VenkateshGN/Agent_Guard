"""Isolated unit tests for the AgentGuard Python SDK (sdk/python/agentguard)."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

_SDK_DIR = str(Path(__file__).resolve().parents[2] / "sdk" / "python")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)

from agentguard import (  # noqa: E402
    AgentGuardAuthError,
    AgentGuardAuthorizationError,
    AgentGuardClient,
    AgentGuardConfig,
    AgentGuardConflictError,
    AgentGuardConnectionError,
    AgentGuardIdempotencyConflictError,
    AgentGuardNotFoundError,
    AgentGuardRateLimitError,
    AgentGuardSDKError,
    AgentGuardServerError,
    AgentGuardTimeoutError,
    AgentGuardValidationError,
)

_API_KEY = f"ag_dev_123456789.{'S' * 43}"
_NOW = datetime(2026, 12, 24, 21, 0, 0, tzinfo=UTC).isoformat()


def _action_json(action_id=None, *, status="RECEIVED", replay=False, idem="k-1") -> dict:
    return {
        "id": str(action_id or uuid4()),
        "agent_id": str(uuid4()),
        "action_type": "payment.refund",
        "name": "Refund",
        "description": None,
        "requested_payload": {"order_id": "ord-1", "amount": 10},
        "context": {},
        "idempotency_key": idem,
        "status": status,
        "correlation_id": "corr_sdk_test",
        "idempotent_replay": replay,
        "created_at": _NOW,
        "updated_at": _NOW,
    }


def test_config_validation_and_repr_redacts_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = AgentGuardConfig(base_url="http://127.0.0.1:8000/", api_key=_API_KEY, timeout=10.0)
    assert cfg.base_url == "http://127.0.0.1:8000"
    assert _API_KEY not in repr(cfg)

    with pytest.raises(ValueError):
        AgentGuardConfig(base_url="ftp://bad", api_key=_API_KEY)
    with pytest.raises(ValueError):
        AgentGuardConfig(base_url="http://127.0.0.1:8000", api_key="   ")
    with pytest.raises(ValueError):
        AgentGuardConfig(base_url="http://127.0.0.1:8000", api_key=_API_KEY, timeout=999.0)

    monkeypatch.setenv("AGENTGUARD_BASE_URL", "https://guard.example.com/")
    monkeypatch.setenv("AGENTGUARD_API_KEY", _API_KEY)
    monkeypatch.setenv("AGENTGUARD_TIMEOUT_SECONDS", "20")
    with AgentGuardClient.from_env(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={}))
    ) as client:
        assert client.base_url == "https://guard.example.com"
        assert client.timeout == 20.0
        assert _API_KEY not in repr(client)
    assert client.is_closed is True


def test_submit_auth_header_idempotent_replay_and_no_blind_retries() -> None:
    captured: list[httpx.Request] = []
    calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        captured.append(request)
        if request.url.path == "/api/v1/actions" and request.method == "POST":
            return httpx.Response(
                201 if calls == 1 else 200,
                json=_action_json(replay=(calls > 1), idem="stable-key-1"),
            )
        return httpx.Response(404, json={"error": {"code": "NOT_FOUND", "message": "not found"}})

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_API_KEY,
        transport=httpx.MockTransport(_handler),
    ) as client:
        a1 = client.actions.submit(
            action_type="payment.refund",
            name="Refund",
            idempotency_key="stable-key-1",
            requested_payload={"order_id": "ord-1", "amount": 10},
            correlation_id="corr-caller-1",
        )
        a2 = client.actions.submit(
            action_type="payment.refund",
            name="Refund",
            idempotency_key="stable-key-1",
            requested_payload={"order_id": "ord-1", "amount": 10},
        )
        assert a1.status == "RECEIVED"
        assert a1.idempotent_replay is False
        assert a2.idempotent_replay is True
        assert captured[0].headers["Authorization"] == f"Bearer {_API_KEY}"
        assert captured[0].headers["Idempotency-Key"] == "stable-key-1"
        assert captured[0].headers["X-Correlation-ID"] == "corr-caller-1"
        assert captured[1].headers["Idempotency-Key"] == "stable-key-1"
        body = json.loads(captured[0].content.decode("utf-8"))
        assert body["requested_payload"] == {"order_id": "ord-1", "amount": 10}


@pytest.mark.parametrize(
    ("status_code", "err_code", "expected_exc"),
    [
        (401, "INVALID_API_KEY", AgentGuardAuthError),
        (403, "AGENT_NOT_ACTIVE", AgentGuardAuthorizationError),
        (404, "ACTION_NOT_FOUND", AgentGuardNotFoundError),
        (422, "VALIDATION_ERROR", AgentGuardValidationError),
        (409, "CONFLICT", AgentGuardConflictError),
        (409, "IDEMPOTENCY_KEY_CONFLICT", AgentGuardIdempotencyConflictError),
        (429, "RATE_LIMITED", AgentGuardRateLimitError),
        (500, "INTERNAL_ERROR", AgentGuardServerError),
    ],
)
def test_error_mapping_and_secret_redaction(
    status_code: int,
    err_code: str,
    expected_exc: type[AgentGuardSDKError],
) -> None:
    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code,
            json={
                "error": {
                    "code": err_code,
                    "message": f"failed with key {_API_KEY}",
                    "correlation_id": "corr_err_1",
                    "details": {"echo": _API_KEY},
                }
            },
        )

    with (
        AgentGuardClient(
            base_url="http://127.0.0.1:8000",
            api_key=_API_KEY,
            transport=httpx.MockTransport(_handler),
        ) as client,
        pytest.raises(expected_exc) as exc_info,
    ):
        client.agents.me()

    assert exc_info.value.code == err_code
    assert exc_info.value.status_code == status_code
    assert _API_KEY not in str(exc_info.value)
    assert _API_KEY not in json.dumps(exc_info.value.details)


def test_connection_and_timeout_do_not_retry_post() -> None:
    connect_attempts = 0
    timeout_attempts = 0

    def _conn_fail(request: httpx.Request) -> httpx.Response:
        nonlocal connect_attempts
        connect_attempts += 1
        raise httpx.ConnectError("refused", request=request)

    def _timeout_fail(request: httpx.Request) -> httpx.Response:
        nonlocal timeout_attempts
        timeout_attempts += 1
        raise httpx.ReadTimeout("timed out", request=request)

    with (
        AgentGuardClient(
            base_url="http://127.0.0.1:8000",
            api_key=_API_KEY,
            transport=httpx.MockTransport(_conn_fail),
        ) as client,
        pytest.raises(AgentGuardConnectionError),
    ):
        client.actions.submit(action_type="a.b", name="n", idempotency_key="k1")
    assert connect_attempts == 1

    with (
        AgentGuardClient(
            base_url="http://127.0.0.1:8000",
            api_key=_API_KEY,
            transport=httpx.MockTransport(_timeout_fail),
        ) as client,
        pytest.raises(AgentGuardTimeoutError),
    ):
        client.actions.submit(action_type="a.b", name="n", idempotency_key="k2")
    assert timeout_attempts == 1


def test_closed_client_rejects_requests() -> None:
    client = AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_API_KEY,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})),
    )
    client.close()
    with pytest.raises(AgentGuardSDKError) as exc_info:
        client.agents.me()
    assert exc_info.value.code == "CLIENT_CLOSED"


def test_get_approval_delegates_to_evaluation_endpoint() -> None:
    action_id = uuid4()
    approval_id = uuid4()

    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == f"/api/v1/actions/{action_id}/evaluation"
        return httpx.Response(
            200,
            json={
                "action_id": str(action_id),
                "agent_id": str(uuid4()),
                "status": "AWAITING_APPROVAL",
                "correlation_id": "corr_ev_1",
                "approval": {
                    "id": str(approval_id),
                    "status": "PENDING",
                    "requested_at": _NOW,
                },
            },
        )

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_API_KEY,
        transport=httpx.MockTransport(_handler),
    ) as client:
        approval = client.actions.get_approval(action_id)
        assert approval is not None
        assert approval.id == approval_id
        assert approval.status == "PENDING"
