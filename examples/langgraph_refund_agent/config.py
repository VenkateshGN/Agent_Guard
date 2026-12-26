"""Environment-backed configuration for the external LangGraph refund agent.

Security invariants:
- Reads ONLY agent-facing settings (``AGENTGUARD_BASE_URL``, ``AGENTGUARD_API_KEY``,
  ``AGENTGUARD_TIMEOUT_SECONDS``, and bounded polling controls).
- NEVER reads ``DATABASE_URL``, ``STRIPE_TEST_API_KEY``, ``REVIEWER_API_KEY``, or
  ``API_KEY_PEPPER``.
- Masks ``api_key`` in ``repr()`` and provides ``redact_sensitive_text()`` for console output.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT_SECONDS = 15.0
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_MAX_POLL_ATTEMPTS = 30

# Defense-in-depth patterns redacted before any console/summary string is emitted.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ag_(?:dev|stg|prod)_[A-Za-z0-9._-]+"),
    re.compile(r"(?:sk|rk)_(?:test|live)_[A-Za-z0-9]+"),
    re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
    re.compile(r"ag_exec_[A-Za-z0-9]+"),
)

FORBIDDEN_AGENT_STATE_KEYS: frozenset[str] = frozenset(
    {
        "stripe_api_key",
        "stripe_test_api_key",
        "database_url",
        "postgres_password",
        "oidc_client_secret",
        "access_token",
        "id_token",
        "x-reviewer-key",
        "internal_idempotency_key",
    }
)


def redact_sensitive_text(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact API keys, bearer tokens, Stripe keys, and internal execution keys from text."""
    sanitized = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    for pattern in _SECRET_PATTERNS:
        sanitized = pattern.sub("[REDACTED]", sanitized)
    return sanitized


@dataclass(frozen=True, slots=True)
class RefundAgentConfig:
    """Typed, secret-safe runtime configuration for the external LangGraph refund agent."""

    base_url: str = DEFAULT_BASE_URL
    api_key: str = field(default="", repr=False)
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    max_poll_attempts: int = DEFAULT_MAX_POLL_ATTEMPTS

    def __post_init__(self) -> None:
        cleaned_url = self.base_url.strip().rstrip("/")
        if not cleaned_url.startswith(("http://", "https://")):
            raise ValueError("AGENTGUARD_BASE_URL must start with http:// or https://.")
        if not self.api_key or not self.api_key.strip():
            raise ValueError("AGENTGUARD_API_KEY must not be blank.")
        if not (0.5 <= self.timeout_seconds <= 120.0):
            raise ValueError("AGENTGUARD_TIMEOUT_SECONDS must be between 0.5 and 120.0.")
        if not (0.0 <= self.poll_interval_seconds <= 60.0):
            raise ValueError("REFUND_AGENT_POLL_INTERVAL_SECONDS must be between 0.0 and 60.0.")
        if not (1 <= self.max_poll_attempts <= 300):
            raise ValueError("REFUND_AGENT_MAX_POLL_ATTEMPTS must be between 1 and 300.")
        object.__setattr__(self, "base_url", cleaned_url)
        object.__setattr__(self, "api_key", self.api_key.strip())

    def __repr__(self) -> str:
        return (
            f"RefundAgentConfig(base_url={self.base_url!r}, api_key='[REDACTED]', "
            f"timeout_seconds={self.timeout_seconds!r}, "
            f"poll_interval_seconds={self.poll_interval_seconds!r}, "
            f"max_poll_attempts={self.max_poll_attempts!r})"
        )

    @classmethod
    def from_env(cls) -> RefundAgentConfig:
        """Load strictly agent-facing configuration from environment variables."""
        base_url = os.environ.get("AGENTGUARD_BASE_URL", DEFAULT_BASE_URL)
        api_key = os.environ.get("AGENTGUARD_API_KEY", "")
        timeout_raw = os.environ.get("AGENTGUARD_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS))
        poll_interval_raw = os.environ.get(
            "REFUND_AGENT_POLL_INTERVAL_SECONDS",
            str(DEFAULT_POLL_INTERVAL_SECONDS),
        )
        max_polls_raw = os.environ.get(
            "REFUND_AGENT_MAX_POLL_ATTEMPTS",
            str(DEFAULT_MAX_POLL_ATTEMPTS),
        )
        try:
            timeout_seconds = float(timeout_raw)
            poll_interval_seconds = float(poll_interval_raw)
            max_poll_attempts = int(max_polls_raw)
        except ValueError as exc:
            raise ValueError(
                "Invalid numeric value in agent timeout or polling environment variables."
            ) from exc

        return cls(
            base_url=base_url,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            poll_interval_seconds=poll_interval_seconds,
            max_poll_attempts=max_poll_attempts,
        )
