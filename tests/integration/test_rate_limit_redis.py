"""Live Redis 7 distributed concurrency & FastAPI integration tests (Week 7 Step 7E)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError

from app.core.config import Settings, get_settings
from app.core.rate_limit import (
    RATE_LIMIT_KEY_NAMESPACE,
    DistributedRateLimiter,
    FailMode,
    RateLimitPolicy,
    RateLimitScope,
    get_redis_client,
)
from app.db.session import get_db
from app.main import create_app

pytestmark = pytest.mark.integration


def _redis_settings(**overrides) -> Settings:
    base = get_settings()
    defaults = {
        "rate_limit_enabled": True,
        "rate_limit_window_seconds": 60,
        "rate_limit_auth_failure_limit": 3,
        "rate_limit_auth_failure_window_seconds": 60,
        "reviewer_api_key": SecretStr("rev_rl_step7e_key_0123456789ABCDEFGH"),
    }
    defaults.update(overrides)
    return base.model_copy(update=defaults)


def _require_redis() -> None:
    try:
        get_redis_client(get_settings()).ping()
    except (RedisError, OSError) as exc:
        pytest.skip(f"Redis unavailable: {exc.__class__.__name__}")


def test_live_redis_atomic_fixed_window_expiry_and_isolation() -> None:
    _require_redis()
    settings = _redis_settings()
    limiter = DistributedRateLimiter(settings=settings)
    policy = RateLimitPolicy(
        scope=RateLimitScope.AGENT_READ,
        limit=3,
        window_seconds=2,
        fail_mode=FailMode.OPEN,
        endpoint_category="test_read",
    )

    # First 3 allowed, 4th rejected with Retry-After / reset > 0.
    results = [
        limiter.check(scope=policy.scope, identity="agent:A", policy=policy) for _ in range(4)
    ]
    assert [r.allowed for r in results] == [True, True, True, False]
    assert [r.remaining for r in results] == [2, 1, 0, 0]
    assert 1 <= results[3].reset_seconds <= 2

    # Separate identity has independent quota.
    other_id = limiter.check(scope=policy.scope, identity="agent:B", policy=policy)
    assert other_id.allowed is True
    assert other_id.remaining == 2

    # Separate scope has independent quota.
    other_scope_policy = RateLimitPolicy(
        scope=RateLimitScope.AGENT_SUBMIT,
        limit=3,
        window_seconds=2,
        fail_mode=FailMode.OPEN,
        endpoint_category="test_submit",
    )
    other_scope = limiter.check(
        scope=other_scope_policy.scope,
        identity="agent:A",
        policy=other_scope_policy,
    )
    assert other_scope.allowed is True

    # Confirm NO raw identity string appears anywhere in Redis keys.
    client = get_redis_client(settings)
    keys = [k.decode("utf-8") for k in client.scan_iter(match=f"{RATE_LIMIT_KEY_NAMESPACE}:*")]
    assert keys
    assert all("agent:A" not in k and "agent:B" not in k for k in keys)

    # Wait for window expiry and verify quota resets cleanly.
    time.sleep(2.2)
    after_expiry = limiter.check(scope=policy.scope, identity="agent:A", policy=policy)
    assert after_expiry.allowed is True
    assert after_expiry.current_count == 1


def test_live_redis_concurrent_threads_and_multiple_processes_never_exceed_limit() -> None:
    _require_redis()
    settings = _redis_settings()
    policy = RateLimitPolicy(
        scope=RateLimitScope.AGENT_SUBMIT,
        limit=10,
        window_seconds=30,
        fail_mode=FailMode.CLOSED,
        endpoint_category="test_conc",
    )

    # 30 concurrent calls across 3 separate DistributedRateLimiter instances -> EXACTLY 10 allowed.
    limiters = [DistributedRateLimiter(settings=settings) for _ in range(3)]
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [
            pool.submit(
                limiters[i % 3].check,
                scope=policy.scope,
                identity="agent:conc-shared",
                policy=policy,
            )
            for i in range(30)
        ]
        decisions = [f.result() for f in futs]

    allowed_count = sum(1 for d in decisions if d.allowed)
    assert allowed_count == 10

    # Cross-process verification: 4 independent Python processes hit the same Redis key (limit 8).
    worker_code = (
        "import json\n"
        "from app.core.rate_limit import (\n"
        "    DistributedRateLimiter, FailMode, RateLimitPolicy, RateLimitScope,\n"
        ")\n"
        "lim = DistributedRateLimiter()\n"
        "pol = RateLimitPolicy(\n"
        "    scope=RateLimitScope.EXECUTION_EXECUTE,\n"
        "    limit=8,\n"
        "    window_seconds=30,\n"
        "    fail_mode=FailMode.CLOSED,\n"
        "    endpoint_category='mp',\n"
        ")\n"
        "res = [\n"
        "    lim.check(scope=pol.scope, identity='agent:mp-shared', policy=pol).allowed\n"
        "    for _ in range(5)\n"
        "]\n"
        "print(json.dumps(res))\n"
    )
    procs = [
        subprocess.Popen([sys.executable, "-c", worker_code], stdout=subprocess.PIPE, text=True)
        for _ in range(4)
    ]
    total_allowed = 0
    for p in procs:
        out, _ = p.communicate(timeout=15)
        assert p.returncode == 0
        total_allowed += sum(1 for flag in json.loads(out) if flag)
    assert total_allowed == 8


def test_http_429_headers_auth_failure_throttling_and_redis_outage_reconciliation() -> None:
    _require_redis()
    settings = _redis_settings(rate_limit_dashboard_read_limit=2)
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    rev_headers = {
        "X-Reviewer-Key": "rev_rl_step7e_key_0123456789ABCDEFGH",
        "X-Reviewer-ID": "rl-reviewer",
    }

    with (
        patch("app.core.rate_limit.limiter.get_settings", return_value=settings),
        patch("app.modules.approvals.dependencies.get_settings", return_value=settings),
        patch("app.modules.dashboard.router._dashboard_service") as mock_dash,
        TestClient(app) as client,
    ):
        mock_dash.get_overview.return_value = {
            "total_agents": 0,
            "active_agents": 0,
            "inactive_agents": 0,
            "total_actions": 0,
            "actions_awaiting_approval": 0,
            "actions_approved": 0,
            "actions_rejected": 0,
            "actions_executing": 0,
            "actions_escalated": 0,
            "successful_executions": 0,
            "failed_executions": 0,
            "unknown_executions": 0,
            "pending_recovery_decisions": 0,
        }

        r1 = client.get("/api/v1/dashboard/overview", headers=rev_headers)
        r2 = client.get("/api/v1/dashboard/overview", headers=rev_headers)
        r3 = client.get("/api/v1/dashboard/overview", headers=rev_headers)
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r1.headers["X-RateLimit-Limit"] == "2"
        assert r2.headers["X-RateLimit-Remaining"] == "0"
        assert r3.status_code == 429
        assert r3.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
        assert "Retry-After" in r3.headers
        assert "X-RateLimit-Reset" in r3.headers
        assert "X-Correlation-ID" in r3.headers

        # Failed reviewer authentication throttling (limit=3).
        bad_headers = {"X-Reviewer-Key": "wrong_key", "X-Reviewer-ID": "rl-attacker"}
        assert client.get("/api/v1/dashboard/overview", headers=bad_headers).status_code == 401
        assert client.get("/api/v1/dashboard/overview", headers=bad_headers).status_code == 401
        assert client.get("/api/v1/dashboard/overview", headers=bad_headers).status_code == 401
        assert client.get("/api/v1/dashboard/overview", headers=bad_headers).status_code == 429

    # Redis outage: UNKNOWN reconciliation endpoint MUST remain available (fail open)!
    broken_redis = MagicMock()
    broken_redis.script_load.side_effect = RedisConnectionError("redis down")
    broken_limiter = DistributedRateLimiter(redis_client=broken_redis, settings=settings)

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=broken_limiter),
        patch("app.modules.approvals.dependencies.get_settings", return_value=settings),
        patch("app.modules.execution.router._reconciliation_service") as mock_rec,
        TestClient(app) as client,
    ):
        mock_rec.reconcile_unknown.return_value = {"processed_count": 0, "results": []}
        r_rec = client.post("/api/v1/executions/reconcile-unknown", headers=rev_headers)
        assert r_rec.status_code == 200
