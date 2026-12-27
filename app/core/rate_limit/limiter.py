"""Atomic Redis Lua-backed distributed rate limiter with HMAC-hashed key design.

Security invariants:
- Never stores raw API keys, JWTs, reviewer credentials, Authorization headers, or
  idempotency keys in Redis keys or logs.
- Keys are namespaced and versioned: ``ag:rl:v1:<scope>:<hmac_sha256[:24]>``.
- Uses a single atomic Lua script (INCR + conditional EXPIRE + TTL check).
- Never holds database locks while calling Redis.
- Logs only safe metadata (scope, category, truncated hash, result, fail action).
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from pathlib import Path

import redis
from redis.exceptions import RedisError

from app.core.config import Settings, get_settings
from app.core.logging import get_logger
from app.core.rate_limit.exceptions import (
    RateLimitDecision,
    RateLimitExceededError,
    RateLimitUnavailableError,
)
from app.core.rate_limit.policies import (
    RATE_LIMIT_KEY_NAMESPACE,
    FailMode,
    RateLimitPolicy,
    RateLimitScope,
    build_policy,
)
from app.core.rate_limit.redis_client import get_redis_client

logger = get_logger(__name__)

_LUA_PATH = Path(__file__).resolve().parent / "lua" / "fixed_window.lua"
_FIXED_WINDOW_LUA = _LUA_PATH.read_text(encoding="utf-8")


def derive_rate_limit_key_secret(settings: Settings) -> bytes:
    """Derive a dedicated HMAC key for rate-limit identifiers (never uses raw pepper directly)."""
    if settings.rate_limit_key_secret is not None:
        return settings.rate_limit_key_secret.get_secret_value().encode("utf-8")
    pepper = settings.api_key_pepper.get_secret_value().encode("utf-8")
    return hmac.new(pepper, b"agentguard-rate-limit-v1", hashlib.sha256).digest()


def hash_identity(raw_identity: str, *, key_secret: bytes) -> str:
    """Return a stable, non-reversible 24-hex-char keyed HMAC digest for an identity."""
    digest = hmac.new(key_secret, raw_identity.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[:24]


def build_redis_key(scope: RateLimitScope, identity_digest: str) -> str:
    """Build a versioned, namespaced Redis key containing zero raw identity/secret data."""
    return f"{RATE_LIMIT_KEY_NAMESPACE}:{scope.value}:{identity_digest}"


class DistributedRateLimiter:
    """Thread-safe fixed-window rate limiter backed by an atomic Redis Lua script."""

    def __init__(
        self,
        *,
        redis_client: redis.Redis | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._client = redis_client
        self._settings = settings
        self._script_sha: str | None = None
        self._lock = threading.Lock()

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def _get_client(self, settings: Settings) -> redis.Redis:
        return self._client if self._client is not None else get_redis_client(settings)

    def _eval_atomic(
        self,
        client: redis.Redis,
        *,
        key: str,
        limit: int,
        window_seconds: int,
    ) -> tuple[int, int, int]:
        # Try EVALSHA first for bandwidth efficiency; reload automatically on NOSCRIPT.
        with self._lock:
            sha = self._script_sha
        if sha is None:
            sha = str(client.script_load(_FIXED_WINDOW_LUA))
            with self._lock:
                self._script_sha = sha
        try:
            raw = client.evalsha(sha, 1, key, limit, window_seconds)
        except redis.exceptions.NoScriptError:
            sha = str(client.script_load(_FIXED_WINDOW_LUA))
            with self._lock:
                self._script_sha = sha
            raw = client.evalsha(sha, 1, key, limit, window_seconds)

        if not isinstance(raw, (list, tuple)) or len(raw) != 3:
            raise ValueError("Unexpected Redis Lua script response shape.")
        allowed_flag, current_count, ttl_seconds = int(raw[0]), int(raw[1]), int(raw[2])
        return allowed_flag, current_count, ttl_seconds

    def _log_decision(
        self,
        *,
        policy: RateLimitPolicy,
        identity_digest: str,
        decision: RateLimitDecision,
    ) -> None:
        level = (
            logger.warning
            if (not decision.allowed or not decision.redis_available)
            else logger.debug
        )
        level(
            "Rate limit evaluated",
            extra={
                "rate_limit_scope": policy.scope.value,
                "endpoint_category": policy.endpoint_category,
                # Only truncated HMAC prefix is ever logged — never raw key or full Redis key.
                "identity_hash": identity_digest[:12],
                "allowed": decision.allowed,
                "remaining": decision.remaining,
                "reset_seconds": decision.reset_seconds,
                "redis_available": decision.redis_available,
                "fail_action": decision.fail_action,
            },
        )

    def check(
        self,
        *,
        scope: RateLimitScope,
        identity: str,
        policy: RateLimitPolicy | None = None,
    ) -> RateLimitDecision:
        """Evaluate one fixed-window rate-limit check atomically in Redis."""
        settings = self._get_settings()
        active_policy = policy if policy is not None else build_policy(scope, settings)
        key_secret = derive_rate_limit_key_secret(settings)
        identity_digest = hash_identity(identity, key_secret=key_secret)

        if not settings.rate_limit_enabled:
            return RateLimitDecision(
                allowed=True,
                limit=active_policy.limit,
                remaining=active_policy.limit,
                reset_seconds=active_policy.window_seconds,
                current_count=0,
                redis_available=True,
                fail_action="disabled",
            )

        redis_key = build_redis_key(active_policy.scope, identity_digest)

        try:
            client = self._get_client(settings)
            allowed_flag, current_count, ttl_seconds = self._eval_atomic(
                client,
                key=redis_key,
                limit=active_policy.limit,
                window_seconds=active_policy.window_seconds,
            )
        except (RedisError, OSError, ValueError) as exc:
            logger.warning(
                "Rate limiter Redis error (%s) on scope=%s fail_mode=%s",
                exc.__class__.__name__,
                active_policy.scope.value,
                active_policy.fail_mode.value,
            )
            if active_policy.fail_mode is FailMode.CLOSED:
                decision = RateLimitDecision(
                    allowed=False,
                    limit=active_policy.limit,
                    remaining=0,
                    reset_seconds=active_policy.window_seconds,
                    current_count=0,
                    redis_available=False,
                    fail_action="fail_closed",
                )
                self._log_decision(
                    policy=active_policy,
                    identity_digest=identity_digest,
                    decision=decision,
                )
                return decision

            decision = RateLimitDecision(
                allowed=True,
                limit=active_policy.limit,
                remaining=active_policy.limit,
                reset_seconds=active_policy.window_seconds,
                current_count=0,
                redis_available=False,
                fail_action="fail_open",
            )
            self._log_decision(
                policy=active_policy,
                identity_digest=identity_digest,
                decision=decision,
            )
            return decision

        remaining = max(0, active_policy.limit - current_count)
        reset_seconds = max(1, ttl_seconds)
        decision = RateLimitDecision(
            allowed=(allowed_flag == 1),
            limit=active_policy.limit,
            remaining=remaining,
            reset_seconds=reset_seconds,
            current_count=current_count,
            redis_available=True,
            fail_action="none",
        )
        self._log_decision(
            policy=active_policy,
            identity_digest=identity_digest,
            decision=decision,
        )
        return decision

    def enforce(
        self,
        *,
        scope: RateLimitScope,
        identity: str,
        policy: RateLimitPolicy | None = None,
    ) -> RateLimitDecision:
        """Check quota and raise HTTP 429 (exceeded) or HTTP 503 (fail-closed outage)."""
        decision = self.check(scope=scope, identity=identity, policy=policy)
        if not decision.redis_available and decision.fail_action == "fail_closed":
            raise RateLimitUnavailableError()
        if not decision.allowed:
            raise RateLimitExceededError(decision)
        return decision


_default_limiter = DistributedRateLimiter()


def get_rate_limiter() -> DistributedRateLimiter:
    """Return the process-wide DistributedRateLimiter instance."""
    return _default_limiter
