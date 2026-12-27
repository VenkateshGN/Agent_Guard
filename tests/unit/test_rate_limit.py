"""Unit tests for Week 7 Step 7E distributed rate limiter, policies, keys, and redaction."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock

import pytest
from pydantic import SecretStr, ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings
from app.core.rate_limit import (
    RATE_LIMIT_KEY_NAMESPACE,
    DistributedRateLimiter,
    FailMode,
    RateLimitDecision,
    RateLimitExceededError,
    RateLimitScope,
    RateLimitUnavailableError,
    build_policy,
    build_redis_key,
    derive_rate_limit_key_secret,
    hash_identity,
    is_sensitive_action_type,
)


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "redis_url": "redis://localhost:6379/0",
        "rate_limit_enabled": True,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_key_hashing_namespace_isolation_and_no_raw_secrets() -> None:
    s = _settings(rate_limit_key_secret=SecretStr("r" * 40))
    secret = derive_rate_limit_key_secret(s)
    raw_api_key = "ag_" + "dev_" + "123456789." + ("K" * 24)
    digest1 = hash_identity(raw_api_key, key_secret=secret)
    digest2 = hash_identity(raw_api_key, key_secret=secret)
    assert digest1 == digest2
    assert len(digest1) == 24
    assert raw_api_key not in digest1

    key_submit = build_redis_key(RateLimitScope.AGENT_SUBMIT, digest1)
    key_read = build_redis_key(RateLimitScope.AGENT_READ, digest1)
    assert key_submit.startswith(f"{RATE_LIMIT_KEY_NAMESPACE}:agent_submit:")
    assert key_submit != key_read
    assert raw_api_key not in key_submit


def test_sensitive_action_detection_and_fail_mode_matrix() -> None:
    assert is_sensitive_action_type("payment.refund") is True
    assert is_sensitive_action_type("payment.payout") is True
    assert is_sensitive_action_type("inventory.read") is False
    assert is_sensitive_action_type(None) is False

    s = _settings()
    # Financial, execution, approval mutations, RETRY recovery execution, and reviewer auth
    # failures MUST fail closed on Redis outage.
    assert build_policy(RateLimitScope.AGENT_SENSITIVE_SUBMIT, s).fail_mode is FailMode.CLOSED
    assert build_policy(RateLimitScope.EXECUTION_EXECUTE, s).fail_mode is FailMode.CLOSED
    assert build_policy(RateLimitScope.REVIEWER_APPROVAL, s).fail_mode is FailMode.CLOSED
    assert build_policy(RateLimitScope.REVIEWER_RECOVERY_EXECUTE, s).fail_mode is FailMode.CLOSED
    assert build_policy(RateLimitScope.AUTH_FAILURE_REVIEWER, s).fail_mode is FailMode.CLOSED

    # Reconciliation, diagnosis, read-only verification, non-side-effecting recovery decisions,
    # dashboard, and ordinary reads intentionally fail open so UNKNOWN investigation stays online.
    assert build_policy(RateLimitScope.RECONCILIATION, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.DIAGNOSIS_READ, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.REVIEWER_VERIFY, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.REVIEWER_RECOVERY, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.DASHBOARD_READ, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.DASHBOARD_AUDIT_READ, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.AGENT_READ, s).fail_mode is FailMode.OPEN
    assert build_policy(RateLimitScope.AUTH_FAILURE_AGENT, s).fail_mode is FailMode.OPEN


def test_rate_limit_headers_and_config_validation() -> None:
    decision = RateLimitDecision(
        allowed=False,
        limit=10,
        remaining=0,
        reset_seconds=42,
        current_count=11,
        redis_available=True,
        fail_action="none",
    )
    assert decision.to_headers(include_retry_after=True) == {
        "X-RateLimit-Limit": "10",
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": "42",
        "Retry-After": "42",
    }

    with pytest.raises(ValidationError):
        _settings(redis_url="http://localhost:6379/0")
    with pytest.raises(ValidationError):
        _settings(rate_limit_key_secret=SecretStr("too-short"))
    assert (
        _settings(redis_url="rediss://redis.prod.example:6380/0")
        .redis_url.get_secret_value()
        .startswith("rediss://")
    )


def test_fail_open_vs_fail_closed_and_redacted_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    broken_redis = MagicMock()
    broken_redis.script_load.side_effect = RedisConnectionError("redis down")
    limiter = DistributedRateLimiter(redis_client=broken_redis, settings=_settings())
    raw_secret_identity = "ag_" + "dev_" + "987654321." + ("S" * 24)

    with caplog.at_level(logging.WARNING):
        # Reconciliation & diagnosis remain available (fail open).
        rec = limiter.enforce(scope=RateLimitScope.RECONCILIATION, identity=raw_secret_identity)
        assert rec.allowed is True
        assert rec.redis_available is False
        assert rec.fail_action == "fail_open"

        diag = limiter.enforce(scope=RateLimitScope.DIAGNOSIS_READ, identity=raw_secret_identity)
        assert diag.allowed is True
        assert diag.fail_action == "fail_open"

        # Sensitive financial execution fails closed (HTTP 503).
        with pytest.raises(RateLimitUnavailableError) as exc_503:
            limiter.enforce(scope=RateLimitScope.EXECUTION_EXECUTE, identity=raw_secret_identity)
        assert exc_503.value.status_code == 503

    # Raw identity must NEVER appear in logs.
    combined_logs = "\n".join(r.getMessage() for r in caplog.records)
    assert raw_secret_identity not in combined_logs


def test_unexpected_lua_response_and_exceeded_exception() -> None:
    bad_redis = MagicMock()
    bad_redis.script_load.return_value = "sha1"
    bad_redis.evalsha.return_value = ["only-one"]
    limiter = DistributedRateLimiter(redis_client=bad_redis, settings=_settings())

    # Unexpected response triggers fail-closed on EXECUTION_EXECUTE.
    with pytest.raises(RateLimitUnavailableError):
        limiter.enforce(scope=RateLimitScope.EXECUTION_EXECUTE, identity="agent:1")

    # Exceeded limit raises HTTP 429 RateLimitExceededError.
    over_redis = MagicMock()
    over_redis.script_load.return_value = "sha1"
    over_redis.evalsha.return_value = [0, 21, 15]
    over_limiter = DistributedRateLimiter(redis_client=over_redis, settings=_settings())
    with pytest.raises(RateLimitExceededError) as exc_429:
        over_limiter.enforce(scope=RateLimitScope.AGENT_READ, identity="agent:1")
    assert exc_429.value.status_code == 429
    assert exc_429.value.code == "RATE_LIMIT_EXCEEDED"
    assert exc_429.value.decision.reset_seconds == 15
