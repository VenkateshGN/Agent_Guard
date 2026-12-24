"""Typed exception hierarchy for the AgentGuard Python SDK.

Security invariants:
- Configured API keys and Authorization headers are ALWAYS redacted from error messages
  and details.
- Transport errors (connection/timeout) are explicitly distinct from HTTP action outcomes.
"""

from __future__ import annotations

from typing import Any


def redact_secret(text: str, secret: str | None) -> str:
    """Replace any occurrence of ``secret`` inside ``text`` with ``[REDACTED]``."""
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _sanitize_details(details: Any, secret: str | None) -> dict[str, Any]:
    if not isinstance(details, dict):
        return {}

    def _clean(value: Any) -> Any:
        if isinstance(value, str):
            return redact_secret(value, secret)
        if isinstance(value, list):
            return [_clean(item) for item in value]
        if isinstance(value, dict):
            return {str(k): _clean(v) for k, v in value.items()}
        return value

    return _clean(details)


class AgentGuardSDKError(Exception):
    """Base exception for all errors raised by the AgentGuard Python SDK."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "SDK_ERROR",
        status_code: int | None = None,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
        secret: str | None = None,
    ) -> None:
        self.message = redact_secret(message, secret)
        self.code = code
        self.status_code = status_code
        self.correlation_id = correlation_id
        self.details = _sanitize_details(details, secret)
        super().__init__(self.message)


class AgentGuardAPIError(AgentGuardSDKError):
    """Error returned by the AgentGuard HTTP API."""


class AgentGuardAuthError(AgentGuardAPIError):
    """Raised on HTTP 401 (missing, invalid, expired, or revoked API key)."""


class AgentGuardAuthorizationError(AgentGuardAPIError):
    """Raised on HTTP 403 (suspended/revoked agent or unauthorized operation)."""


class AgentGuardNotFoundError(AgentGuardAPIError):
    """Raised on HTTP 404 (resource missing or owned by another agent)."""


class AgentGuardValidationError(AgentGuardAPIError):
    """Raised on HTTP 400 or 422 (malformed JSON, invalid header, or schema failure)."""


class AgentGuardConflictError(AgentGuardAPIError):
    """Raised on HTTP 409 (lifecycle state conflict or active resource conflict)."""


class AgentGuardIdempotencyConflictError(AgentGuardConflictError):
    """Raised on HTTP 409 when an Idempotency-Key is reused with a different payload."""


class AgentGuardRateLimitError(AgentGuardAPIError):
    """Raised on HTTP 429 (rate limit exceeded)."""


class AgentGuardServerError(AgentGuardAPIError):
    """Raised on HTTP 5xx (server unavailable or unexpected internal error)."""


class AgentGuardTransportError(AgentGuardSDKError):
    """Base error for network/transport failures (outcome is UNKNOWN, not FAILED)."""


class AgentGuardConnectionError(AgentGuardTransportError):
    """Raised when AgentGuard cannot be reached or the connection drops mid-request."""


class AgentGuardTimeoutError(AgentGuardTransportError):
    """Raised when an HTTP request exceeds the configured client timeout."""


def error_from_response(
    *,
    status_code: int,
    body: Any,
    header_correlation_id: str | None = None,
    secret: str | None = None,
) -> AgentGuardAPIError:
    """Map an AgentGuard HTTP error response to a typed SDK exception."""
    code = "HTTP_ERROR"
    message = f"AgentGuard API request failed with HTTP {status_code}."
    correlation_id = header_correlation_id
    details: dict[str, Any] = {}

    if isinstance(body, dict) and isinstance(body.get("error"), dict):
        err = body["error"]
        if isinstance(err.get("code"), str):
            code = err["code"]
        if isinstance(err.get("message"), str) and err["message"]:
            message = err["message"]
        if isinstance(err.get("correlation_id"), str):
            correlation_id = err["correlation_id"]
        if isinstance(err.get("details"), dict):
            details = err["details"]

    kwargs: dict[str, Any] = {
        "code": code,
        "status_code": status_code,
        "correlation_id": correlation_id,
        "details": details,
        "secret": secret,
    }

    if status_code == 401:
        return AgentGuardAuthError(message, **kwargs)
    if status_code == 403:
        return AgentGuardAuthorizationError(message, **kwargs)
    if status_code == 404:
        return AgentGuardNotFoundError(message, **kwargs)
    if status_code in (400, 422):
        return AgentGuardValidationError(message, **kwargs)
    if status_code == 409:
        if code == "IDEMPOTENCY_KEY_CONFLICT":
            return AgentGuardIdempotencyConflictError(message, **kwargs)
        return AgentGuardConflictError(message, **kwargs)
    if status_code == 429:
        return AgentGuardRateLimitError(message, **kwargs)
    if 500 <= status_code <= 599:
        return AgentGuardServerError(message, **kwargs)
    return AgentGuardAPIError(message, **kwargs)
