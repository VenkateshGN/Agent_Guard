"""Canonical exceptions and HTTP header helpers for distributed rate limiting."""

from __future__ import annotations

from dataclasses import dataclass

from app.core.exceptions import AgentGuardError


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Result of one atomic rate-limit check."""

    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int
    current_count: int
    redis_available: bool
    fail_action: str  # "none" | "fail_open" | "fail_closed"

    def to_headers(self, *, include_retry_after: bool = False) -> dict[str, str]:
        headers = {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(max(0, self.remaining)),
            "X-RateLimit-Reset": str(max(1, self.reset_seconds)),
        }
        if include_retry_after:
            headers["Retry-After"] = str(max(1, self.reset_seconds))
        return headers


class RateLimitExceededError(AgentGuardError):
    """Raised with HTTP 429 when a caller exceeds their distributed quota."""

    def __init__(self, decision: RateLimitDecision) -> None:
        super().__init__(
            message="Rate limit exceeded. Retry after the reset window.",
            code="RATE_LIMIT_EXCEEDED",
            status_code=429,
        )
        self.decision = decision


class RateLimitUnavailableError(AgentGuardError):
    """Raised with HTTP 503 when Redis is unavailable on a fail-closed operation."""

    def __init__(self) -> None:
        super().__init__(
            message="Rate limiting service is temporarily unavailable.",
            code="RATE_LIMIT_UNAVAILABLE",
            status_code=503,
        )
