"""Security & reliability tests for Week 9 Step 9C Phase 3B-4 (L-06)."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr, ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings
from app.core.rate_limit import (
    DistributedRateLimiter,
    FailMode,
    RateLimitScope,
    RateLimitUnavailableError,
    build_policy,
    get_redis_client,
    reset_redis_client,
)
from app.core.rate_limit import redis_client as redis_client_mod
from app.core.rate_limit.redis_client import _redis_cache_key


def _settings(*, app_env: str = "test", **overrides) -> Settings:
    is_prod = app_env == "production"
    defaults = {
        "_env_file": None,
        "app_env": app_env,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "reviewer_auth_mode": "oidc" if is_prod else "legacy_shared_key",
        "oidc_issuer": "https://idp.example.test/" if is_prod else None,
        "oidc_audience": "agentguard-api" if is_prod else None,
        "oidc_jwks_url": "https://idp.example.test/.well-known/jwks.json" if is_prod else None,
        "redis_url": "redis://localhost:6379/0",
        "rate_limit_enabled": True,
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.fixture(autouse=True)
def _reset_cached_redis():
    reset_redis_client()
    yield
    reset_redis_client()


# ---------------------------------------------------------------------------
# L-06.1: AUTH_FAILURE_AGENT fail-mode behavior
# ---------------------------------------------------------------------------


def test_auth_failure_agent_defaults_closed_in_production_and_rejects_open() -> None:
    prod = _settings(app_env="production")
    assert build_policy(RateLimitScope.AUTH_FAILURE_AGENT, prod).fail_mode is FailMode.CLOSED
    assert build_policy(RateLimitScope.AGENT_SENSITIVE_SUBMIT, prod).fail_mode is FailMode.CLOSED

    # Unrelated investigation/read policies intentionally remain OPEN in production.
    for open_scope in (
        RateLimitScope.RECONCILIATION,
        RateLimitScope.DIAGNOSIS_READ,
        RateLimitScope.REVIEWER_VERIFY,
        RateLimitScope.REVIEWER_RECOVERY,
        RateLimitScope.DASHBOARD_READ,
        RateLimitScope.DASHBOARD_AUDIT_READ,
        RateLimitScope.AGENT_READ,
    ):
        assert build_policy(open_scope, prod).fail_mode is FailMode.OPEN

    with pytest.raises(ValidationError, match="RATE_LIMIT_AUTH_FAILURE_AGENT_FAIL_MODE"):
        _settings(app_env="production", rate_limit_auth_failure_agent_fail_mode="open")

    # Dev/test keep default OPEN and allow explicit CLOSED opt-in.
    dev = _settings(app_env="development")
    assert build_policy(RateLimitScope.AUTH_FAILURE_AGENT, dev).fail_mode is FailMode.OPEN
    dev_closed = _settings(app_env="development", rate_limit_auth_failure_agent_fail_mode="closed")
    assert build_policy(RateLimitScope.AUTH_FAILURE_AGENT, dev_closed).fail_mode is FailMode.CLOSED


# ---------------------------------------------------------------------------
# L-06.2: Production rejects RATE_LIMIT_ENABLED=false
# ---------------------------------------------------------------------------


def test_production_rejects_disabled_rate_limiting_while_dev_test_allow() -> None:
    with pytest.raises(ValidationError, match="RATE_LIMIT_ENABLED"):
        _settings(app_env="production", rate_limit_enabled=False)

    assert _settings(app_env="development", rate_limit_enabled=False).rate_limit_enabled is False
    assert _settings(app_env="test", rate_limit_enabled=False).rate_limit_enabled is False


def test_production_lifespan_refuses_bypassed_disabled_rate_limiting() -> None:
    from fastapi.testclient import TestClient

    from app.main import create_app

    bypassed = _settings(app_env="production").model_copy(update={"rate_limit_enabled": False})
    with (
        patch("app.main.get_settings", return_value=bypassed),
        pytest.raises(RuntimeError, match="RATE_LIMIT_ENABLED=false"),
        TestClient(create_app()),
    ):
        pass


# ---------------------------------------------------------------------------
# L-06.3: Redis initialization failures honor OPEN/CLOSED fail modes
# ---------------------------------------------------------------------------


def test_redis_init_failure_respects_open_and_closed_modes_and_recovers() -> None:
    settings = _settings(app_env="test")
    limiter = DistributedRateLimiter(settings=settings)

    # 1. Construction failure under OPEN mode -> fails open.
    with patch(
        "app.core.rate_limit.limiter.get_redis_client",
        side_effect=RedisConnectionError("init failed"),
    ):
        open_dec = limiter.enforce(scope=RateLimitScope.RECONCILIATION, identity="rev:alice")
        assert open_dec.allowed is True
        assert open_dec.redis_available is False
        assert open_dec.fail_action == "fail_open"

    # 2. Construction failure under CLOSED mode -> fails closed (503).
    with (
        patch(
            "app.core.rate_limit.limiter.get_redis_client",
            side_effect=RedisConnectionError("init failed"),
        ),
        pytest.raises(RateLimitUnavailableError),
    ):
        limiter.enforce(scope=RateLimitScope.AGENT_SENSITIVE_SUBMIT, identity="agent:1")

    # 3. Recovery once Redis client becomes available again.
    healthy_client = MagicMock()
    healthy_client.script_load.return_value = "sha123"
    healthy_client.evalsha.return_value = [1, 1, 60]
    with patch("app.core.rate_limit.limiter.get_redis_client", return_value=healthy_client):
        recovered = limiter.enforce(scope=RateLimitScope.AGENT_SENSITIVE_SUBMIT, identity="agent:1")
        assert recovered.allowed is True
        assert recovered.redis_available is True
        assert recovered.fail_action == "none"

    # 4. Command failure under OPEN & CLOSED modes still behaves identically.
    healthy_client.evalsha.side_effect = RedisConnectionError("cmd failed")
    with patch("app.core.rate_limit.limiter.get_redis_client", return_value=healthy_client):
        cmd_open = limiter.enforce(scope=RateLimitScope.RECONCILIATION, identity="rev:alice")
        assert cmd_open.allowed is True
        assert cmd_open.fail_action == "fail_open"
        with pytest.raises(RateLimitUnavailableError):
            limiter.enforce(scope=RateLimitScope.AGENT_SENSITIVE_SUBMIT, identity="agent:1")

    # 5. Unrelated programming error / BaseException must NOT be swallowed.
    with (
        patch("app.core.rate_limit.limiter.get_redis_client", side_effect=TypeError("bug")),
        pytest.raises(TypeError, match="bug"),
    ):
        limiter.enforce(scope=RateLimitScope.RECONCILIATION, identity="rev:alice")


# ---------------------------------------------------------------------------
# L-06.4: Redis client cache key includes password without leaking secrets
# ---------------------------------------------------------------------------


def test_redis_client_cache_key_separates_passwords_and_does_not_leak(
    caplog: pytest.LogCaptureFixture,
) -> None:
    pw_one = "super-secret-redis-password-one"
    pw_two = "super-secret-redis-password-two"

    s1 = _settings(redis_password=SecretStr(pw_one))
    s1_dup = _settings(redis_password=SecretStr(pw_one))
    s2 = _settings(redis_password=SecretStr(pw_two))
    s_none = _settings(redis_password=None)
    s_empty = _settings(redis_password=SecretStr(""))
    s_pool = _settings(redis_password=SecretStr(pw_one), redis_max_connections=50)

    k1 = _redis_cache_key(s1)
    assert k1 == _redis_cache_key(s1_dup)
    assert k1 != _redis_cache_key(s2)
    assert _redis_cache_key(s_none) != _redis_cache_key(s_empty)
    assert k1 != _redis_cache_key(s_pool)

    # Zero plaintext secret leakage in cache key repr.
    assert pw_one not in repr(k1)
    assert pw_two not in repr(_redis_cache_key(s2))

    created: list[MagicMock] = []

    def _fake_build(_settings: Settings) -> MagicMock:
        m = MagicMock()
        created.append(m)
        return m

    with (
        caplog.at_level(logging.DEBUG),
        patch("app.core.rate_limit.redis_client.build_redis_client", side_effect=_fake_build),
    ):
        c1 = get_redis_client(s1)
        c1_again = get_redis_client(s1_dup)
        assert c1 is c1_again
        assert len(created) == 1

        c2 = get_redis_client(s2)
        assert c2 is not c1
        assert len(created) == 2
        c1.close.assert_called_once()

    assert pw_one not in caplog.text
    assert pw_two not in caplog.text


def test_failed_redis_client_build_does_not_poison_cache() -> None:
    s1 = _settings(redis_password=SecretStr("first-pass"))
    s2 = _settings(redis_password=SecretStr("second-pass"))
    healthy = MagicMock()

    with (
        patch(
            "app.core.rate_limit.redis_client.build_redis_client",
            side_effect=RedisConnectionError("cannot build"),
        ),
        pytest.raises(RedisConnectionError),
    ):
        get_redis_client(s1)
    assert redis_client_mod._cached_client is None
    assert redis_client_mod._cached_key is None

    # First succeeds, then rotating password fails -> old healthy client stays cached!
    with patch("app.core.rate_limit.redis_client.build_redis_client", return_value=healthy):
        assert get_redis_client(s1) is healthy

    with (
        patch(
            "app.core.rate_limit.redis_client.build_redis_client",
            side_effect=RedisConnectionError("rotation build failed"),
        ),
        pytest.raises(RedisConnectionError),
    ):
        get_redis_client(s2)
    assert redis_client_mod._cached_client is healthy
    healthy.close.assert_not_called()
