"""Regression & security tests for Week 9 Step 9C Phase 3B-3 (M-07)."""

from __future__ import annotations

import asyncio
import json
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.core.exceptions import RequestValidationError
from app.core.http_middleware import RequestBodySizeLimitMiddleware, SecurityHeadersMiddleware
from app.core.pagination import MAX_PAGE_OFFSET, validate_page_offset
from app.core.rate_limit import DistributedRateLimiter, RateLimitDecision
from app.core.rbac import ReviewerRole
from app.db.session import get_db
from app.main import create_app
from app.modules.approvals.dependencies import AuthenticatedReviewer, get_authenticated_reviewer
from app.modules.approvals.schemas import PendingApprovalListResponse
from app.modules.approvals.service import ApprovalService
from app.modules.dashboard.schemas import PaginatedResponse
from app.modules.dashboard.service import DashboardService
from app.modules.execution.schemas import ExecutionListResponse
from app.modules.execution.service import ExecutionService
from app.modules.gateway.dependencies import AuthenticatedAgent, get_authenticated_agent
from app.modules.gateway.service import GatewayService

_REV_KEY = "rev_phase3b3_test_key_0123456789ABCDEFGH"


def _settings(*, app_env: str = "test", **overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "app_env": app_env,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "reviewer_api_key": SecretStr(_REV_KEY) if app_env != "production" else None,
        "reviewer_auth_mode": "oidc" if app_env == "production" else "legacy_shared_key",
        "oidc_issuer": "https://idp.example.test/" if app_env == "production" else None,
        "oidc_audience": "agentguard-api" if app_env == "production" else None,
        "oidc_jwks_url": (
            "https://idp.example.test/.well-known/jwks.json" if app_env == "production" else None
        ),
        "max_request_body_bytes": 1_024,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _allow_limiter() -> DistributedRateLimiter:
    limiter = MagicMock(spec=DistributedRateLimiter)
    limiter.enforce.return_value = RateLimitDecision(
        allowed=True,
        limit=120,
        remaining=119,
        reset_seconds=60,
        current_count=1,
        redis_available=True,
        fail_action="none",
    )
    return limiter


def _run_asgi(
    app,
    *,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    chunks: list[bytes],
) -> tuple[int, dict[str, str], bytes]:
    sent: list[dict] = []
    idx = 0

    async def receive():
        nonlocal idx
        if idx < len(chunks):
            body = chunks[idx]
            idx += 1
            return {"type": "http.request", "body": body, "more_body": idx < len(chunks)}
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    hdrs = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start["headers"]}
    return int(start["status"]), hdrs, body


# ---------------------------------------------------------------------------
# A. Request body size limit middleware
# ---------------------------------------------------------------------------


def test_body_limit_allows_valid_json_and_multipart_below_limit() -> None:
    app = FastAPI()
    called: list[bytes] = []

    @app.post("/echo")
    async def echo(request: Request):
        raw = await request.body()
        called.append(raw)
        return {"size": len(raw)}

    wrapped = SecurityHeadersMiddleware(
        RequestBodySizeLimitMiddleware(app, max_bytes=1_024),
        enable_hsts=False,
    )

    with TestClient(wrapped) as client:
        ok = client.post("/echo", json={"hello": "world"})
        assert ok.status_code == 200
        assert ok.json()["size"] > 0

        mp = client.post(
            "/echo",
            files={"file": ("clip.bin", b"0123456789" * 20, "application/octet-stream")},
        )
        assert mp.status_code == 200
        assert b"clip.bin" in called[-1]
        assert b"0123456789" * 20 in called[-1]


def test_body_limit_rejects_oversized_malformed_negative_and_duplicate_content_length() -> None:
    route_called = False

    async def downstream(scope, receive, send):
        nonlocal route_called
        route_called = True
        raise AssertionError("Downstream must not be invoked")

    wrapped = SecurityHeadersMiddleware(
        RequestBodySizeLimitMiddleware(downstream, max_bytes=128),
        enable_hsts=False,
    )

    for bad_headers, expected_status in [
        ([(b"content-length", b"129")], 413),
        ([(b"content-length", b"-5")], 400),
        ([(b"content-length", b"abc")], 400),
        ([(b"content-length", b"10"), (b"content-length", b"10")], 400),
    ]:
        status_code, hdrs, raw = _run_asgi(
            wrapped,
            method="POST",
            path="/api/v1/actions",
            headers=bad_headers,
            chunks=[b"{}"],
        )
        assert status_code == expected_status
        assert hdrs["x-content-type-options"] == "nosniff"
        assert hdrs["cache-control"] == "no-store"
        assert "error" in json.loads(raw)
        assert route_called is False


def test_body_limit_rejects_chunked_and_misleading_content_length_before_json_parse() -> None:
    downstream_called = False
    app = FastAPI()

    @app.post("/api/v1/parse")
    async def parse(request: Request):
        nonlocal downstream_called
        downstream_called = True
        return await request.json()

    wrapped = SecurityHeadersMiddleware(
        RequestBodySizeLimitMiddleware(app, max_bytes=128),
        enable_hsts=False,
    )

    # 1. Chunked request without Content-Length exceeding limit across multiple chunks.
    status_chunked, hdrs_c, _ = _run_asgi(
        wrapped,
        method="POST",
        path="/api/v1/parse",
        headers=[(b"transfer-encoding", b"chunked"), (b"content-type", b"application/json")],
        chunks=[b"a" * 60, b"b" * 60, b"c" * 20],
    )
    assert status_chunked == 413
    assert hdrs_c["cache-control"] == "no-store"
    assert downstream_called is False

    # 2. Misleading Content-Length smaller than actual streamed bytes.
    status_mislead, _, _ = _run_asgi(
        wrapped,
        method="POST",
        path="/api/v1/parse",
        headers=[(b"content-length", b"10"), (b"content-type", b"application/json")],
        chunks=[b"x" * 200],
    )
    assert status_mislead == 413
    assert downstream_called is False


# ---------------------------------------------------------------------------
# B. Pagination bounds (MAX_PAGE_OFFSET = 10_000) across all 9 routes & services
# ---------------------------------------------------------------------------


def test_all_nine_paginated_routes_accept_10000_and_reject_10001() -> None:
    assert MAX_PAGE_OFFSET == 10_000
    agent = MagicMock()
    agent.id = uuid4()
    auth_agent = AuthenticatedAgent(agent=agent, api_key=MagicMock(id=uuid4()))
    reviewer = AuthenticatedReviewer(
        reviewer_id="m07-rev",
        roles=frozenset({ReviewerRole.ADMIN}),
        auth_method="legacy_shared_key",
    )

    gw_svc = MagicMock()
    gw_svc.list_actions.return_value = ([], 0)
    app_svc = MagicMock()
    app_svc.list_pending.return_value = PendingApprovalListResponse(
        items=[], total=0, limit=20, offset=MAX_PAGE_OFFSET
    )
    exec_svc = MagicMock()
    exec_svc.list_executions.return_value = ExecutionListResponse(
        items=[], total=0, limit=20, offset=MAX_PAGE_OFFSET
    )
    dash_svc = MagicMock()
    empty_page = PaginatedResponse(items=[], total=0, limit=20, offset=MAX_PAGE_OFFSET)
    dash_svc.list_agents.return_value = empty_page
    dash_svc.list_actions.return_value = empty_page
    dash_svc.list_approvals.return_value = empty_page
    dash_svc.list_executions.return_value = empty_page
    dash_svc.list_recovery_decisions.return_value = empty_page
    dash_svc.list_audit_events.return_value = empty_page

    app = create_app()
    app.dependency_overrides[get_authenticated_agent] = lambda: auth_agent
    app.dependency_overrides[get_authenticated_reviewer] = lambda: reviewer
    app.dependency_overrides[get_db] = lambda: MagicMock()

    routes = [
        "/api/v1/actions",
        "/api/v1/approvals/pending",
        "/api/v1/executions",
        "/api/v1/dashboard/agents",
        "/api/v1/dashboard/actions",
        "/api/v1/dashboard/approvals",
        "/api/v1/dashboard/executions",
        "/api/v1/dashboard/recovery-decisions",
        "/api/v1/dashboard/audit-events",
    ]
    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=_allow_limiter()),
        patch("app.modules.gateway.router._gateway_service", gw_svc),
        patch("app.modules.approvals.router._approval_service", app_svc),
        patch("app.modules.execution.router._execution_service", exec_svc),
        patch("app.modules.dashboard.router._dashboard_service", dash_svc),
        TestClient(app) as client,
    ):
        for path in routes:
            r_ok = client.get(path, params={"offset": MAX_PAGE_OFFSET})
            assert r_ok.status_code == 200, f"{path} offset=10000: {r_ok.status_code} {r_ok.text}"
            r_bad = client.get(path, params={"offset": MAX_PAGE_OFFSET + 1})
            assert r_bad.status_code == 422, f"{path} offset=10001: {r_bad.status_code}"


def test_service_level_pagination_offset_bounds() -> None:
    for bad in (-1, MAX_PAGE_OFFSET + 1, True):
        with pytest.raises(RequestValidationError):
            validate_page_offset(bad)
    validate_page_offset(0)
    validate_page_offset(MAX_PAGE_OFFSET)

    db = MagicMock()
    agent = MagicMock(id=uuid4())
    with pytest.raises(RequestValidationError):
        GatewayService().list_actions(db, agent=agent, limit=10, offset=MAX_PAGE_OFFSET + 1)
    with pytest.raises(RequestValidationError):
        ApprovalService().list_pending(db, limit=10, offset=MAX_PAGE_OFFSET + 1)
    with pytest.raises(RequestValidationError):
        ExecutionService().list_executions(db, agent=agent, limit=10, offset=MAX_PAGE_OFFSET + 1)
    dash = DashboardService(repository=MagicMock())
    for method in (
        dash.list_agents,
        dash.list_actions,
        dash.list_approvals,
        dash.list_executions,
        dash.list_recovery_decisions,
        dash.list_audit_events,
    ):
        with pytest.raises(RequestValidationError):
            method(db, limit=10, offset=MAX_PAGE_OFFSET + 1)


# ---------------------------------------------------------------------------
# C. Security headers & D. Production documentation exposure
# ---------------------------------------------------------------------------


def test_security_headers_and_docs_in_test_and_development() -> None:
    test_settings = _settings(app_env="test")
    with patch("app.main.get_settings", return_value=test_settings):
        app = create_app()
        with TestClient(app) as client:
            # Non-API success (/health): security headers present, no HSTS, no forced no-store.
            r_health = client.get("/health")
            assert r_health.status_code == 200
            assert r_health.headers["x-content-type-options"] == "nosniff"
            assert r_health.headers["x-frame-options"] == "DENY"
            assert r_health.headers["referrer-policy"] == "strict-origin-when-cross-origin"
            assert "strict-transport-security" not in r_health.headers
            assert "cache-control" not in r_health.headers

            # API error response: security headers AND Cache-Control: no-store.
            r_err = client.get("/api/v1/does-not-exist")
            assert r_err.status_code == 404
            assert r_err.headers["x-content-type-options"] == "nosniff"
            assert r_err.headers["x-frame-options"] == "DENY"
            assert r_err.headers["referrer-policy"] == "strict-origin-when-cross-origin"
            assert r_err.headers["cache-control"] == "no-store"
            assert "strict-transport-security" not in r_err.headers

            # Docs enabled in test/development.
            assert client.get("/docs").status_code == 200
            assert client.get("/redoc").status_code == 200
            assert client.get("/openapi.json").status_code == 200


def test_production_enables_hsts_and_disables_docs_endpoints() -> None:
    prod_settings = _settings(app_env="production")
    with patch("app.main.get_settings", return_value=prod_settings):
        app = create_app()
        with TestClient(app) as client:
            r_health = client.get("/health")
            assert r_health.status_code == 200
            assert "max-age=" in r_health.headers["strict-transport-security"]

            for docs_path in ("/docs", "/redoc", "/openapi.json"):
                r = client.get(docs_path)
                assert r.status_code == 404, f"{docs_path} returned {r.status_code}"
                assert "max-age=" in r.headers["strict-transport-security"]
                assert r.headers["x-content-type-options"] == "nosniff"
