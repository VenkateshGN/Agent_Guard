"""Configuration for the AgentGuard Python SDK."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT_SECONDS = 15.0
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 120.0


def validate_base_url(base_url: str) -> str:
    """Validate and normalize an AgentGuard base URL (http/https only)."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty http:// or https:// URL.")
    normalized = base_url.strip().rstrip("/")
    parsed = urlparse(normalized)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("base_url must include an http:// or https:// scheme and host.")
    return normalized


def validate_api_key(api_key: str) -> str:
    """Validate that an API key is a non-blank string without control characters."""
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("api_key must be a non-empty string.")
    cleaned = api_key.strip()
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("api_key must not contain whitespace or control characters.")
    return cleaned


def validate_timeout(timeout: float) -> float:
    """Validate bounded request timeout in seconds."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a numeric value in seconds.")
    value = float(timeout)
    if not (MIN_TIMEOUT_SECONDS <= value <= MAX_TIMEOUT_SECONDS):
        raise ValueError(
            f"timeout must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds."
        )
    return value


def validate_idempotency_key(idempotency_key: str) -> str:
    """Validate caller-supplied idempotency key matching AgentGuard gateway rules."""
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise ValueError("idempotency_key must be a non-empty string.")
    cleaned = idempotency_key.strip()
    if len(cleaned) > 255:
        raise ValueError("idempotency_key must be at most 255 characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("idempotency_key must not contain control characters.")
    return cleaned


@dataclass(frozen=True, slots=True)
class AgentGuardConfig:
    """Immutable SDK connection configuration (API key excluded from repr)."""

    base_url: str
    api_key: str = field(repr=False)
    timeout: float = DEFAULT_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_url", validate_base_url(self.base_url))
        object.__setattr__(self, "api_key", validate_api_key(self.api_key))
        object.__setattr__(self, "timeout", validate_timeout(self.timeout))

    def __repr__(self) -> str:
        return (
            f"AgentGuardConfig(base_url={self.base_url!r}, "
            f"api_key='[REDACTED]', timeout={self.timeout!r})"
        )

    @classmethod
    def from_env(
        cls,
        *,
        base_url_env: str = "AGENTGUARD_BASE_URL",
        api_key_env: str = "AGENTGUARD_API_KEY",
        timeout_env: str = "AGENTGUARD_TIMEOUT_SECONDS",
    ) -> AgentGuardConfig:
        """Load SDK configuration from environment variables without hardcoded secrets."""
        base_url = os.environ.get(base_url_env, DEFAULT_BASE_URL)
        api_key = os.environ.get(api_key_env)
        if not api_key:
            raise ValueError(f"Environment variable {api_key_env} is required.")
        raw_timeout = os.environ.get(timeout_env)
        timeout = float(raw_timeout) if raw_timeout is not None else DEFAULT_TIMEOUT_SECONDS
        return cls(base_url=base_url, api_key=api_key, timeout=timeout)
