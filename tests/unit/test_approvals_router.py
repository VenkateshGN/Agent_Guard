"""Focused offline unit tests for Step 3F-3 Human Approval Manager FastAPI router."""

from __future__ import annotations

from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import ActionState, ApprovalStatus
from app.core.exceptions import ConflictError, ResourceNotFoundError
from app.db.base import utc_now
from app.db.session import get_db
from app.main import create_app
from app.modules.approvals.dependencies import AuthenticatedReviewer
from app.modules.approvals.schemas import (
    ApprovalDecisionResponse,
    ExpireApprovalsResponse,
    PendingApprovalListResponse,
)

_TEST_REVIEWER_KEY = "rev_router_test_0123456789abcdef_XYZ987"
_TEST_REVIEWER_ID = "reviewer-alice"


def _settings(*, reviewer_key: str | None = _TEST_REVIEWER_KEY) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_api_key=SecretStr(reviewer_key) if reviewer_key is not None else None,
    )


def _reviewer_headers(
    *,
    key: str = _TEST_REVIEWER_KEY,
    reviewer_id: str = _TEST_REVIEWER_ID,
    corr_id: str | None = None,
) -> dict[str, str]:
    headers = {"X-Reviewer-Key": key, "X-Reviewer-ID": reviewer_id}
    if corr_id is not None:
        headers["X-Correlation-ID"] = corr_id
    return headers


def _decision_response(
    *,
    approval_status: ApprovalStatus,
    action_status: ActionState,
    action_corr_id: str,
    comment: str | None = None,
    reason: str | None = "Approval reason.",
) -> ApprovalDecisionResponse:
    now = utc_now()
    return ApprovalDecisionResponse(
        approval_id=uuid4(),
        action_id=uuid4(),
        approval_status=approval_status,
        action_status=action_status,
        approver_id=_TEST_REVIEWER_ID,
        reason=reason,
        comment=comment,
        requested_at=now,
        decided_at=now,
        expires_at=None,
        correlation_id=action_corr_id,
    )


def test_app_startup_and_routes_work_without_reviewer_key_configured() -> None:
    app = create_app()
    paths = set(app.openapi()["paths"])
    assert "/health" in paths
    assert "/api/v1/actions" in paths
    assert "/api/v1/actions/{action_id}/evaluate" in paths
    assert "/api/v1/approvals/pending" in paths
    assert "/api/v1/approvals/{approval_id}/approve" in paths
    assert "/api/v1/approvals/{approval_id}/reject" in paths
    assert "/api/v1/approvals/expire" in paths

    with (
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_settings(reviewer_key=None),
        ),
        TestClient(app) as client,
    ):
        assert client.get("/health").status_code == 200
        res = client.get("/api/v1/approvals/pending", headers=_reviewer_headers())
        assert res.status_code == 503
        assert res.json()["error"]["code"] == "REVIEWER_AUTH_NOT_CONFIGURED"


def test_agent_bearer_token_and_invalid_reviewer_key_rejected_401() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        res_bearer = client.get(
            "/api/v1/approvals/pending",
            headers={"Authorization": f"Bearer {_TEST_REVIEWER_KEY}"},
        )
        assert res_bearer.status_code == 401
        assert res_bearer.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"

        res_wrong = client.get(
            "/api/v1/approvals/pending",
            headers=_reviewer_headers(key="wrong_key_0000000000000000000000000"),
        )
        assert res_wrong.status_code == 401
        assert res_wrong.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"


def test_list_pending_and_pagination_validation() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    expected = PendingApprovalListResponse(items=[], total=0, limit=10, offset=5)
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.approvals.router._approval_service") as mock_svc,
        TestClient(app) as client,
    ):
        mock_svc.list_pending.return_value = expected
        res = client.get(
            "/api/v1/approvals/pending?limit=10&offset=5",
            headers=_reviewer_headers(corr_id="corr_req_123456"),
        )
        assert res.status_code == 200
        assert res.headers["X-Correlation-ID"] == "corr_req_123456"
        assert res.json() == {"items": [], "total": 0, "limit": 10, "offset": 5}
        assert mock_svc.list_pending.call_args.kwargs == {"limit": 10, "offset": 5}

        assert (
            client.get(
                "/api/v1/approvals/pending?limit=101", headers=_reviewer_headers()
            ).status_code
            == 422
        )
        assert (
            client.get(
                "/api/v1/approvals/pending?offset=-1", headers=_reviewer_headers()
            ).status_code
            == 422
        )


def test_approve_preserves_request_vs_action_correlation_id_and_allows_empty_body() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = uuid4()
    resp_obj = _decision_response(
        approval_status=ApprovalStatus.APPROVED,
        action_status=ActionState.APPROVED,
        action_corr_id="corr_original_action_999",
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.approvals.router._approval_service") as mock_svc,
        TestClient(app) as client,
    ):
        mock_svc.approve.return_value = resp_obj
        res = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            headers=_reviewer_headers(corr_id="corr_http_req_111"),
        )

    assert res.status_code == 200
    # HTTP header keeps request correlation ID; JSON body keeps original action correlation ID.
    assert res.headers["X-Correlation-ID"] == "corr_http_req_111"
    assert res.json()["correlation_id"] == "corr_original_action_999"
    assert mock_svc.approve.call_args.kwargs["reviewer"] == AuthenticatedReviewer(
        reviewer_id=_TEST_REVIEWER_ID
    )
    assert mock_svc.approve.call_args.kwargs["comment"] is None


def test_reject_and_error_mappings() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    approval_id = uuid4()
    resp_obj = _decision_response(
        approval_status=ApprovalStatus.REJECTED,
        action_status=ActionState.REJECTED,
        action_corr_id="corr_action_rej_1",
        reason="Insufficient verification.",
    )
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.approvals.router._approval_service") as mock_svc,
        TestClient(app) as client,
    ):
        mock_svc.reject.return_value = resp_obj
        res_ok = client.post(
            f"/api/v1/approvals/{approval_id}/reject",
            headers=_reviewer_headers(),
            json={"reason": "Insufficient verification."},
        )
        assert res_ok.status_code == 200
        assert res_ok.json()["approval_status"] == "REJECTED"

        # Reviewer identity cannot be injected in request body.
        res_extra = client.post(
            f"/api/v1/approvals/{approval_id}/reject",
            headers=_reviewer_headers(),
            json={"reason": "Valid reason.", "approver_id": "spoofed"},
        )
        assert res_extra.status_code == 422

        # 404 unknown approval & 409 expired/already-decided conflicts pass through cleanly.
        mock_svc.approve.side_effect = ResourceNotFoundError(
            "Approval request was not found.", code="APPROVAL_NOT_FOUND"
        )
        res_404 = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            headers=_reviewer_headers(),
        )
        assert res_404.status_code == 404
        assert res_404.json()["error"]["code"] == "APPROVAL_NOT_FOUND"

        mock_svc.approve.side_effect = ConflictError(
            "Approval request has expired.", code="APPROVAL_EXPIRED"
        )
        res_409 = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            headers=_reviewer_headers(),
        )
        assert res_409.status_code == 409
        assert res_409.json()["error"]["code"] == "APPROVAL_EXPIRED"


def test_expire_endpoint_and_limit_bounds() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    expired_id = uuid4()
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.approvals.router._approval_service") as mock_svc,
        TestClient(app) as client,
    ):
        mock_svc.expire_overdue.return_value = ExpireApprovalsResponse(
            expired_count=1,
            expired_approval_ids=[expired_id],
        )
        res = client.post("/api/v1/approvals/expire?limit=25", headers=_reviewer_headers())
        assert res.status_code == 200
        assert res.json() == {"expired_count": 1, "expired_approval_ids": [str(expired_id)]}
        assert mock_svc.expire_overdue.call_args.kwargs == {"limit": 25}

        assert (
            client.post(
                "/api/v1/approvals/expire?limit=501", headers=_reviewer_headers()
            ).status_code
            == 422
        )
