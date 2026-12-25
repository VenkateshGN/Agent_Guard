"""Targeted hardening tests for Week 7 Step 7E Final Hardening Review.

Covers:
1. Complete 12/12 dashboard route rate-limit coverage with single counter & RBAC ordering.
2. Reviewer mutation & execution fail-open vs. fail-closed behavior during Redis outages.
3. Sync/async FastAPI route handler verification across all included routers (41 APIRoutes).
4. Authentication abuse prevention (forwarded headers, arbitrary identity bypass, OIDC/hybrid
   failure throttling, independent authenticated quotas, Redis outage auth behavior).
"""

from __future__ import annotations

import inspect
from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from pydantic import SecretStr
from redis.exceptions import ConnectionError as RedisConnectionError
from starlette.datastructures import Headers

from app.core.config import Settings
from app.core.enums import RecoveryAction
from app.core.exceptions import AgentGuardError, AuthenticationError
from app.core.rate_limit import (
    DistributedRateLimiter,
    RateLimitDecision,
    RateLimitScope,
    RateLimitUnavailableError,
    build_redis_key,
    derive_rate_limit_key_secret,
    hash_identity,
)
from app.core.rate_limit.dependencies import MAX_CLIENT_HOST_LENGTH, client_ip_identifier
from app.core.rbac import ReviewerRole
from app.db.session import get_db
from app.main import create_app
from app.modules.approvals.dependencies import AuthenticatedReviewer, get_authenticated_reviewer
from app.modules.gateway.dependencies import AuthenticatedAgent, get_authenticated_agent

_REV_KEY = "rev_hardening_step7e_key_0123456789ABCDEF"


def _iter_api_routes(app: FastAPI) -> Iterator[APIRoute]:
    """Yield every registered APIRoute including routes wrapped in FastAPI _IncludedRouter."""
    for route in app.routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "original_router"):
            for inner in route.original_router.routes:
                if isinstance(inner, APIRoute):
                    yield inner


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "reviewer_api_key": SecretStr(_REV_KEY),
        "reviewer_auth_mode": "legacy_shared_key",
        "redis_url": "redis://localhost:6379/0",
        "rate_limit_enabled": True,
        "rate_limit_auth_failure_limit": 2,
        "rate_limit_auth_failure_window_seconds": 300,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _sentinel(tag: str) -> AgentGuardError:
    return AgentGuardError(f"reached:{tag}", code="SENTINEL_REACHED", status_code=418)


def _broken_limiter(settings: Settings | None = None) -> DistributedRateLimiter:
    broken_redis = MagicMock()
    broken_redis.script_load.side_effect = RedisConnectionError("redis down")
    return DistributedRateLimiter(redis_client=broken_redis, settings=settings or _settings())


def _allow_decision() -> RateLimitDecision:
    return RateLimitDecision(
        allowed=True,
        limit=120,
        remaining=119,
        reset_seconds=60,
        current_count=1,
        redis_available=True,
        fail_action="none",
    )


def _make_stub_request(
    headers: list[tuple[str, str]] | None = None,
    *,
    host: str | None = "198.51.100.10",
) -> SimpleNamespace:
    raw = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in (headers or [])]
    return SimpleNamespace(
        headers=Headers(raw=raw),
        state=SimpleNamespace(),
        client=SimpleNamespace(host=host) if host is not None else None,
    )


def test_no_async_route_handlers_call_sync_redis() -> None:
    """Every registered FastAPI APIRoute endpoint (including included routers) must be sync."""
    app = create_app()
    all_routes = list(_iter_api_routes(app))
    # Guard against vacuous passes: 39 router endpoints + /health + /ready + /metrics = 42.
    assert len(all_routes) == 42

    async_routes = [
        f"{sorted(route.methods)} {route.path}"
        for route in all_routes
        if inspect.iscoroutinefunction(route.endpoint)
    ]
    assert async_routes == [], f"Unexpected async route handlers: {async_routes}"


def test_all_12_dashboard_routes_enforced_once_with_correct_scope_and_identity() -> None:
    """Verify every single /api/v1/dashboard route enforces exactly one rate-limit check."""
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    reviewer = AuthenticatedReviewer(
        reviewer_id="dash-reviewer-1",
        roles=frozenset({ReviewerRole.ADMIN}),
        auth_method="oidc",
    )
    app.dependency_overrides[get_authenticated_reviewer] = lambda: reviewer

    sample_id = uuid4()
    expected_routes: list[tuple[str, str, RateLimitScope]] = [
        ("/api/v1/dashboard/overview", "get_overview", RateLimitScope.DASHBOARD_READ),
        ("/api/v1/dashboard/agents", "list_agents", RateLimitScope.DASHBOARD_READ),
        (
            f"/api/v1/dashboard/agents/{sample_id}",
            "get_agent_detail",
            RateLimitScope.DASHBOARD_READ,
        ),
        ("/api/v1/dashboard/actions", "list_actions", RateLimitScope.DASHBOARD_READ),
        (
            f"/api/v1/dashboard/actions/{sample_id}",
            "get_action_detail",
            RateLimitScope.DASHBOARD_READ,
        ),
        ("/api/v1/dashboard/approvals", "list_approvals", RateLimitScope.DASHBOARD_READ),
        ("/api/v1/dashboard/executions", "list_executions", RateLimitScope.DASHBOARD_READ),
        (
            f"/api/v1/dashboard/executions/{sample_id}",
            "get_execution_detail",
            RateLimitScope.DASHBOARD_READ,
        ),
        (
            f"/api/v1/dashboard/executions/{sample_id}/diagnosis",
            "get_execution_diagnosis",
            RateLimitScope.DASHBOARD_READ,
        ),
        (
            "/api/v1/dashboard/recovery-decisions",
            "list_recovery_decisions",
            RateLimitScope.DASHBOARD_READ,
        ),
        (
            f"/api/v1/dashboard/recovery-decisions/{sample_id}",
            "get_recovery_decision_detail",
            RateLimitScope.DASHBOARD_READ,
        ),
        (
            "/api/v1/dashboard/audit-events",
            "list_audit_events",
            RateLimitScope.DASHBOARD_AUDIT_READ,
        ),
    ]

    actual_paths = sorted(
        route.path for route in _iter_api_routes(app) if route.path.startswith("/api/v1/dashboard")
    )
    assert len(actual_paths) == 12

    mock_limiter = MagicMock()
    mock_limiter.enforce.return_value = _allow_decision()

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=mock_limiter),
        patch("app.modules.dashboard.router._dashboard_service") as mock_svc,
        TestClient(app) as client,
    ):
        for path, svc_method, expected_scope in expected_routes:
            mock_limiter.enforce.reset_mock()
            getattr(mock_svc, svc_method).side_effect = _sentinel(svc_method)
            resp = client.get(path)
            assert resp.status_code == 418, f"Service not reached on {path}: {resp.status_code}"
            assert resp.json()["error"]["code"] == "SENTINEL_REACHED"
            assert mock_limiter.enforce.call_count == 1, f"Expected 1 check on {path}"
            call_kwargs = mock_limiter.enforce.call_args.kwargs
            assert call_kwargs["scope"] is expected_scope, f"Wrong scope on {path}"
            assert call_kwargs["identity"] == "reviewer:dash-reviewer-1"


def test_rbac_runs_before_rate_limit_check() -> None:
    """Callers lacking RBAC permissions receive 403 without consuming rate-limit quota."""
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    mock_limiter = MagicMock()
    mock_limiter.enforce.return_value = _allow_decision()

    # Empty-role principal denied on /api/v1/dashboard/audit-events.
    no_role_reviewer = AuthenticatedReviewer(
        reviewer_id="no-role",
        roles=frozenset(),
        auth_method="oidc",
    )
    app.dependency_overrides[get_authenticated_reviewer] = lambda: no_role_reviewer
    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=mock_limiter),
        TestClient(app) as client,
    ):
        assert client.get("/api/v1/dashboard/audit-events").status_code == 403
        assert mock_limiter.enforce.call_count == 0

    # VIEWER denied on approval mutation endpoint without consuming approval quota.
    viewer = AuthenticatedReviewer(
        reviewer_id="viewer-only",
        roles=frozenset({ReviewerRole.VIEWER}),
        auth_method="oidc",
    )
    app.dependency_overrides[get_authenticated_reviewer] = lambda: viewer
    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=mock_limiter),
        TestClient(app) as client,
    ):
        assert client.post(f"/api/v1/approvals/{uuid4()}/approve").status_code == 403
        assert mock_limiter.enforce.call_count == 0


def test_redis_outage_matrix_across_mutations_execution_and_reconciliation() -> None:
    """Verify exact fail-closed vs. fail-open behavior during Redis outages."""
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    admin = AuthenticatedReviewer(
        reviewer_id="ops-admin",
        roles=frozenset({ReviewerRole.ADMIN}),
        auth_method="oidc",
    )
    fake_agent = AuthenticatedAgent(
        agent=SimpleNamespace(id=uuid4(), status="ACTIVE"),  # type: ignore[arg-type]
        api_key=SimpleNamespace(),  # type: ignore[arg-type]
    )
    app.dependency_overrides[get_authenticated_reviewer] = lambda: admin
    app.dependency_overrides[get_authenticated_agent] = lambda: fake_agent

    outage_limiter = _broken_limiter()
    target_id = uuid4()

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=outage_limiter),
        patch("app.modules.approvals.router._approval_service") as mock_appr,
        patch("app.modules.execution.router._execution_service") as mock_exec,
        patch("app.modules.execution.router._reconciliation_service") as mock_rec,
        patch("app.modules.execution.router._stale_detector") as mock_stale,
        patch("app.modules.execution.router._verification_service") as mock_ver,
        patch("app.modules.diagnosis.router.get_authenticated_agent", return_value=fake_agent),
        patch("app.modules.diagnosis.router._diagnosis_service") as mock_diag,
        patch("app.modules.recovery.router._recovery_service") as mock_recovery,
        TestClient(app) as client,
    ):
        # --- FAIL CLOSED (503) — side effects & approval authorizations blocked ---
        assert client.post(f"/api/v1/actions/{target_id}/execute").status_code == 503
        assert mock_exec.execute_action.call_count == 0

        assert client.post(f"/api/v1/approvals/{target_id}/approve").status_code == 503
        assert (
            client.post(
                f"/api/v1/approvals/{target_id}/reject",
                json={"reason": "blocked"},
            ).status_code
            == 503
        )
        assert client.post("/api/v1/approvals/expire").status_code == 503
        assert mock_appr.approve.call_count == 0

        # Recovery RETRY approve & execute fail closed (503); service mutation never runs.
        mock_recovery.get_decision_recovery_action.return_value = RecoveryAction.RETRY.value
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/approve").status_code == 503
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/execute").status_code == 503
        assert mock_recovery.approve_decision.call_count == 0
        assert mock_recovery.execute_decision.call_count == 0

        # Unknown/missing recovery decision defaults to fail closed (503) on execute/approve.
        mock_recovery.get_decision_recovery_action.return_value = None
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/execute").status_code == 503
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/approve").status_code == 503

        # --- FAIL OPEN (available) — investigation, reconciliation & defensive ops ---
        mock_stale.sweep_stale.return_value = {
            "scanned_count": 0,
            "marked_unknown_count": 0,
            "execution_ids": [],
        }
        mock_rec.reconcile_unknown.return_value = {"processed_count": 0, "results": []}
        mock_rec.reconcile_execution.side_effect = _sentinel("reconcile")
        mock_ver.verify_execution.side_effect = _sentinel("verify")
        mock_diag.diagnose_for_agent.side_effect = _sentinel("diagnosis")
        mock_recovery.deny_decision.side_effect = _sentinel("deny")
        mock_recovery.cancel_decision.side_effect = _sentinel("cancel")

        assert client.post("/api/v1/executions/sweep-stale").status_code == 200
        assert client.post("/api/v1/executions/reconcile-unknown").status_code == 200

        r_rec = client.post(f"/api/v1/executions/{target_id}/reconcile")
        assert r_rec.status_code == 418
        assert r_rec.json()["error"]["message"] == "reached:reconcile"

        r_ver = client.post(f"/api/v1/executions/{target_id}/verify")
        assert r_ver.status_code == 418
        assert r_ver.json()["error"]["message"] == "reached:verify"

        r_diag = client.get(
            f"/api/v1/executions/{target_id}/diagnosis",
            headers={"Authorization": "Bearer ag_dev_123456789.secret"},
        )
        assert r_diag.status_code == 418
        assert r_diag.json()["error"]["message"] == "reached:diagnosis"

        # RECONCILE recovery decision approve & execute remain open during Redis outage!
        mock_recovery.get_decision_recovery_action.return_value = RecoveryAction.RECONCILE.value
        mock_recovery.approve_decision.side_effect = _sentinel("rec-approve")
        mock_recovery.execute_decision.side_effect = _sentinel("rec-execute")
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/approve").status_code == 418
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/execute").status_code == 418

        # Defensive deny/cancel stay available during Redis outage.
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/deny").status_code == 418
        assert client.post(f"/api/v1/recovery-decisions/{target_id}/cancel").status_code == 418


def test_client_ip_ignores_forwarding_headers_and_bounds_length() -> None:
    req = _make_stub_request(
        [
            ("x-forwarded-for", "203.0.113.1, 10.0.0.1"),
            ("x-real-ip", "203.0.113.2"),
            ("forwarded", "for=203.0.113.3"),
        ],
        host="198.51.100.42",
    )
    assert client_ip_identifier(req) == "ip:198.51.100.42"  # type: ignore[arg-type]

    huge_host = "a" * 500
    huge_req = _make_stub_request(host=huge_host)
    ident = client_ip_identifier(huge_req)  # type: ignore[arg-type]
    assert ident == f"ip:{'a' * MAX_CLIENT_HOST_LENGTH}"

    secret = derive_rate_limit_key_secret(_settings())
    key = build_redis_key(
        RateLimitScope.AUTH_FAILURE_REVIEWER,
        hash_identity(ident, key_secret=secret),
    )
    assert huge_host not in key
    assert len(key.split(":")[-1]) == 24


def test_auth_failure_throttling_covers_oidc_hybrid_and_outage_modes() -> None:
    """Verify OIDC/hybrid missing, malformed, and ambiguous failures call auth-failure limiter."""
    mock_limiter = MagicMock()
    mock_limiter.enforce.return_value = _allow_decision()

    oidc_settings = _settings(
        reviewer_auth_mode="oidc",
        reviewer_api_key=None,
        oidc_issuer="https://idp.example.test",
        oidc_audience="agentguard-api",
        oidc_jwks_url="https://idp.example.test/.well-known/jwks.json",
    )
    hybrid_settings = _settings(
        reviewer_auth_mode="hybrid",
        oidc_issuer="https://idp.example.test",
        oidc_audience="agentguard-api",
        oidc_jwks_url="https://idp.example.test/.well-known/jwks.json",
    )

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=mock_limiter),
        patch("app.modules.approvals.dependencies.get_settings", return_value=oidc_settings),
    ):
        for headers in [
            [],
            [("x-reviewer-key", _REV_KEY), ("x-reviewer-id", "attacker")],
            [("authorization", "Basic dXNlcjpwYXNz")],
            [("authorization", "Bearer tok1"), ("authorization", "Bearer tok2")],
        ]:
            mock_limiter.enforce.reset_mock()
            with pytest.raises(AuthenticationError):
                get_authenticated_reviewer(_make_stub_request(headers))  # type: ignore[arg-type]
            assert mock_limiter.enforce.call_count == 1
            assert mock_limiter.enforce.call_args.kwargs["scope"] is (
                RateLimitScope.AUTH_FAILURE_REVIEWER
            )

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=mock_limiter),
        patch("app.modules.approvals.dependencies.get_settings", return_value=hybrid_settings),
    ):
        for headers in [
            [],
            [("authorization", "Bearer tok"), ("x-reviewer-key", _REV_KEY)],
            [("authorization", "MalformedScheme")],
        ]:
            mock_limiter.enforce.reset_mock()
            with pytest.raises(AuthenticationError):
                get_authenticated_reviewer(_make_stub_request(headers))  # type: ignore[arg-type]
            assert mock_limiter.enforce.call_count == 1
            assert mock_limiter.enforce.call_args.kwargs["scope"] is (
                RateLimitScope.AUTH_FAILURE_REVIEWER
            )

    # During Redis outage: reviewer auth failure fails closed (503); valid reviewer still works!
    outage_limiter = _broken_limiter()
    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=outage_limiter),
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
    ):
        with pytest.raises(RateLimitUnavailableError):
            get_authenticated_reviewer(
                _make_stub_request([("x-reviewer-key", "wrong"), ("x-reviewer-id", "x")])  # type: ignore[arg-type]
            )
        valid_rev = get_authenticated_reviewer(
            _make_stub_request([("x-reviewer-key", _REV_KEY), ("x-reviewer-id", "good-rev")])  # type: ignore[arg-type]
        )
        assert valid_rev.reviewer_id == "good-rev"

    # During Redis outage: agent auth failure fails open (still raises 401 AuthenticationError).
    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=outage_limiter),
        patch("app.modules.gateway.dependencies.get_settings", return_value=_settings()),
        pytest.raises(AuthenticationError),
    ):
        get_authenticated_agent(
            request=_make_stub_request([("authorization", "Bearer invalid-key")]),  # type: ignore[arg-type]
            db=MagicMock(),
        )
