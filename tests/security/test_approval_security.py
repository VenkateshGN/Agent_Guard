"""Security tests for Human Approval Manager endpoints (all 4 routes).

Verifies reviewer authentication isolation, header validation, credential secrecy,
request-body identity-injection rejection, correlation ID separation, and safe error
envelopes through the real FastAPI app, middleware, and exception handlers.
"""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.core.enums import ActionState, ApprovalStatus
from app.db.base import utc_now
from app.db.session import get_db
from app.main import create_app
from app.modules.approvals.dependencies import MAX_REVIEWER_KEY_LENGTH
from app.modules.approvals.schemas import (
    ApprovalDecisionResponse,
    ExpireApprovalsResponse,
    PendingApprovalListResponse,
)

_REVIEWER_KEY = "rev_sec_test_key_0123456789abcdef_XYZ9876"
_WRONG_KEY = "wrong_sec_reviewer_key_NEVER_LEAK_999999"
_AGENT_KEY = f"ag_dev_123456789.{'A' * 43}"
_REVIEWER_ID = "sec-reviewer@example.com"


def _settings(*, reviewer_key: str | None = _REVIEWER_KEY) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_api_key=SecretStr(reviewer_key) if reviewer_key is not None else None,
    )


def _headers(
    *,
    key: str | None = _REVIEWER_KEY,
    reviewer_id: str | None = _REVIEWER_ID,
    corr_id: str | None = None,
) -> dict[str, str]:
    result: dict[str, str] = {}
    if key is not None:
        result["X-Reviewer-Key"] = key
    if reviewer_id is not None:
        result["X-Reviewer-ID"] = reviewer_id
    if corr_id is not None:
        result["X-Correlation-ID"] = corr_id
    return result


def _all_endpoints(approval_id: str) -> list[tuple[str, str, dict | None]]:
    return [
        ("GET", "/api/v1/approvals/pending", None),
        ("POST", f"/api/v1/approvals/{approval_id}/approve", {}),
        ("POST", f"/api/v1/approvals/{approval_id}/reject", {"reason": "Security check reject."}),
        ("POST", "/api/v1/approvals/expire", None),
    ]


def _make_decision(action_corr_id: str = "corr_action_orig_1") -> ApprovalDecisionResponse:
    now = utc_now()
    return ApprovalDecisionResponse(
        approval_id=uuid4(),
        action_id=uuid4(),
        approval_status=ApprovalStatus.APPROVED,
        action_status=ActionState.APPROVED,
        approver_id=_REVIEWER_ID,
        reason="Policy reason.",
        comment=None,
        requested_at=now,
        decided_at=now,
        expires_at=None,
        correlation_id=action_corr_id,
    )


def _call(client: TestClient, method: str, path: str, *, headers, json_body=None):
    return client.request(method, path, headers=headers, json=json_body)


def test_all_four_endpoints_accept_valid_reviewer_credentials() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.approvals.router._approval_service") as mock_svc,
        TestClient(app) as client,
    ):
        mock_svc.list_pending.return_value = PendingApprovalListResponse(
            items=[], total=0, limit=50, offset=0
        )
        mock_svc.approve.return_value = _make_decision()
        mock_svc.reject.return_value = _make_decision()
        mock_svc.expire_overdue.return_value = ExpireApprovalsResponse(
            expired_count=0, expired_approval_ids=[]
        )

        for method, path, body in _all_endpoints(approval_id):
            res = _call(client, method, path, headers=_headers(), json_body=body)
            assert res.status_code == 200, f"{method} {path} -> {res.status_code}: {res.text}"
            assert _REVIEWER_KEY not in res.text


def test_all_four_endpoints_reject_missing_and_wrong_keys_without_leak(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        for method, path, body in _all_endpoints(approval_id):
            res_missing = _call(client, method, path, headers=_headers(key=None), json_body=body)
            assert res_missing.status_code == 401
            assert res_missing.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"

            res_wrong = _call(
                client, method, path, headers=_headers(key=_WRONG_KEY), json_body=body
            )
            assert res_wrong.status_code == 401
            assert res_wrong.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"
            assert _WRONG_KEY not in res_wrong.text
            assert _REVIEWER_KEY not in res_wrong.text

    assert _WRONG_KEY not in caplog.text
    assert _REVIEWER_KEY not in caplog.text


def test_all_four_endpoints_fail_closed_503_when_unconfigured() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    with (
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_settings(reviewer_key=None),
        ),
        TestClient(app) as client,
    ):
        for method, path, body in _all_endpoints(approval_id):
            res = _call(client, method, path, headers=_headers(), json_body=body)
            assert res.status_code == 503
            assert res.json()["error"]["code"] == "REVIEWER_AUTH_NOT_CONFIGURED"
            assert _REVIEWER_KEY not in res.text


def test_agent_bearer_token_rejected_on_all_four_endpoints() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        for method, path, body in _all_endpoints(approval_id):
            res = _call(
                client,
                method,
                path,
                headers={
                    "Authorization": f"Bearer {_AGENT_KEY}",
                    "X-Reviewer-ID": _REVIEWER_ID,
                },
                json_body=body,
            )
            assert res.status_code == 401
            assert res.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"
            assert _AGENT_KEY not in res.text


def test_duplicate_oversized_and_malformed_reviewer_headers_rejected() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    oversized = "r" * (MAX_REVIEWER_KEY_LENGTH + 1)
    bad_reviewer_id = "invalid reviewer / id!"
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        for method, path, body in _all_endpoints(approval_id):
            # Duplicate X-Reviewer-Key
            res_dup_key = _call(
                client,
                method,
                path,
                headers=[
                    ("X-Reviewer-Key", _REVIEWER_KEY),
                    ("X-Reviewer-Key", _REVIEWER_KEY),
                    ("X-Reviewer-ID", _REVIEWER_ID),
                ],
                json_body=body,
            )
            assert res_dup_key.status_code == 401

            # Duplicate X-Reviewer-ID
            res_dup_id = _call(
                client,
                method,
                path,
                headers=[
                    ("X-Reviewer-Key", _REVIEWER_KEY),
                    ("X-Reviewer-ID", "reviewer-1"),
                    ("X-Reviewer-ID", "reviewer-2"),
                ],
                json_body=body,
            )
            assert res_dup_id.status_code == 422

            # Invalid X-Reviewer-ID (must not echo supplied value)
            res_bad_id = _call(
                client,
                method,
                path,
                headers=_headers(reviewer_id=bad_reviewer_id),
                json_body=body,
            )
            assert res_bad_id.status_code == 422
            assert bad_reviewer_id not in res_bad_id.text

            # Oversized key
            res_big = _call(
                client,
                method,
                path,
                headers=_headers(key=oversized),
                json_body=body,
            )
            assert res_big.status_code == 401
            assert oversized not in res_big.text

            # Whitespace / tab in key
            res_ws = _call(
                client,
                method,
                path,
                headers=_headers(key=f"{_REVIEWER_KEY}\t"),
                json_body=body,
            )
            assert res_ws.status_code == 401


def test_reviewer_identity_cannot_be_overridden_in_request_body() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        res_approve = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            headers=_headers(),
            json={"comment": "ok", "approver_id": "spoofed-admin"},
        )
        assert res_approve.status_code == 422

        res_reject = client.post(
            f"/api/v1/approvals/{approval_id}/reject",
            headers=_headers(),
            json={"reason": "Valid reason.", "reviewer_id": "spoofed-admin"},
        )
        assert res_reject.status_code == 422


def test_internal_db_errors_never_leak_sql_or_credentials() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = str(uuid4())
    secret_sql = "SELECT secret_col FROM passwords WHERE key = 'LEAK_ME'"
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.approvals.router._approval_service") as mock_svc,
        TestClient(app, raise_server_exceptions=False) as client,
    ):
        mock_svc.approve.side_effect = OperationalError(secret_sql, {}, Exception("PG_DETAIL"))
        res = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            headers=_headers(corr_id="corr_err_sec_1"),
        )

    assert res.status_code == 500
    assert res.headers["X-Correlation-ID"] == "corr_err_sec_1"
    body = res.json()
    assert body["error"]["code"] == "INTERNAL_ERROR"
    assert secret_sql not in res.text
    assert "PG_DETAIL" not in res.text
    assert "Traceback" not in res.text
    assert _REVIEWER_KEY not in res.text
