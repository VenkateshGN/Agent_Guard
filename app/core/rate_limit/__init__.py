"""Redis-backed distributed rate limiting for AgentGuard (Week 7 Step 7E)."""

from app.core.rate_limit.exceptions import (
    RateLimitDecision,
    RateLimitExceededError,
    RateLimitUnavailableError,
)
from app.core.rate_limit.limiter import (
    DistributedRateLimiter,
    build_redis_key,
    derive_rate_limit_key_secret,
    get_rate_limiter,
    hash_identity,
)
from app.core.rate_limit.policies import (
    FINANCIAL_ACTION_NAMESPACES,
    RATE_LIMIT_KEY_NAMESPACE,
    FailMode,
    RateLimitPolicy,
    RateLimitScope,
    build_policy,
    is_financial_action,
    is_sensitive_action_type,
)
from app.core.rate_limit.redis_client import (
    build_redis_client,
    get_redis_client,
    reset_redis_client,
)

__all__ = [
    "FINANCIAL_ACTION_NAMESPACES",
    "RATE_LIMIT_KEY_NAMESPACE",
    "DistributedRateLimiter",
    "FailMode",
    "RateLimitDecision",
    "RateLimitExceededError",
    "RateLimitPolicy",
    "RateLimitScope",
    "RateLimitUnavailableError",
    "build_policy",
    "build_redis_client",
    "build_redis_key",
    "derive_rate_limit_key_secret",
    "get_rate_limiter",
    "get_redis_client",
    "hash_identity",
    "is_financial_action",
    "is_sensitive_action_type",
    "reset_redis_client",
]
