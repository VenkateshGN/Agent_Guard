"""Domain and HTTP-safe exception hierarchy with a consistent error response envelope."""

from typing import Any


class AgentGuardError(Exception):
    """Base exception carrying a safe, machine-readable API error contract."""

    status_code: int = 500
    default_code: str = "INTERNAL_ERROR"
    default_message: str = "An unexpected internal error occurred."

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        status_code: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.message = message or self.default_message
        self.code = code or self.default_code
        self.status_code = status_code if status_code is not None else type(self).status_code
        self.details: dict[str, Any] = dict(details) if details is not None else {}
        super().__init__(self.message)

    def to_response_payload(self, correlation_id: str) -> dict[str, Any]:
        """Serialize into the canonical AgentGuard error envelope (no tracebacks or secrets)."""
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "correlation_id": correlation_id,
                "details": self.details,
            }
        }


class AuthenticationError(AgentGuardError):
    """Raised on missing, malformed, unknown, revoked, or expired API credentials."""

    status_code = 401
    default_code = "INVALID_API_KEY"
    default_message = "Invalid or expired API key."


class AuthorizationError(AgentGuardError):
    """Raised when an authenticated agent is suspended, revoked, or lacks permission."""

    status_code = 403
    default_code = "AGENT_NOT_ACTIVE"
    default_message = "Agent is not authorized to perform this request."


class ResourceNotFoundError(AgentGuardError):
    """Raised when a resource does not exist or belongs to another agent (avoids IDOR leaks)."""

    status_code = 404
    default_code = "ACTION_NOT_FOUND"
    default_message = "Requested resource was not found."


class IdempotencyConflictError(AgentGuardError):
    """Raised when an Idempotency-Key is reused with a different request payload."""

    status_code = 409
    default_code = "IDEMPOTENCY_KEY_CONFLICT"
    default_message = "Idempotency-Key was already used with a different action request payload."


class ConflictError(AgentGuardError):
    """Raised when an operation conflicts with the current lifecycle state of a resource."""

    status_code = 409
    default_code = "CONFLICT"
    default_message = "The request conflicts with the current resource state."


class PayloadTooLargeError(AgentGuardError):
    """Raised when a JSON payload or context exceeds configured serialized byte limits."""

    status_code = 413
    default_code = "PAYLOAD_TOO_LARGE"
    default_message = "Request payload exceeds the maximum allowed size."


class RequestValidationError(AgentGuardError):
    """Raised on invalid request headers, identifiers, or body schema violations."""

    status_code = 422
    default_code = "VALIDATION_ERROR"
    default_message = "Request validation failed."


class InternalServerError(AgentGuardError):
    """Safe wrapper for unexpected server/database errors without leaking internal details."""

    status_code = 500
    default_code = "INTERNAL_ERROR"
    default_message = "An unexpected internal error occurred."
