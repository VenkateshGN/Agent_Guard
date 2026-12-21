"""Unit tests for the canonical AgentGuard error hierarchy and response envelope."""

from app.core.exceptions import (
    AuthenticationError,
    AuthorizationError,
    IdempotencyConflictError,
    InternalServerError,
    PayloadTooLargeError,
    RequestValidationError,
    ResourceNotFoundError,
)


def test_exception_defaults_and_status_codes() -> None:
    """Each domain exception maps to the approved HTTP status code and safe error code."""
    cases = [
        (AuthenticationError(), 401, "INVALID_API_KEY"),
        (AuthorizationError(), 403, "AGENT_NOT_ACTIVE"),
        (ResourceNotFoundError(), 404, "ACTION_NOT_FOUND"),
        (IdempotencyConflictError(), 409, "IDEMPOTENCY_KEY_CONFLICT"),
        (PayloadTooLargeError(), 413, "PAYLOAD_TOO_LARGE"),
        (RequestValidationError(), 422, "VALIDATION_ERROR"),
        (InternalServerError(), 500, "INTERNAL_ERROR"),
    ]
    for exc, expected_status, expected_code in cases:
        assert exc.status_code == expected_status
        assert exc.code == expected_code
        payload = exc.to_response_payload("corr_test_123")
        assert payload == {
            "error": {
                "code": expected_code,
                "message": exc.message,
                "correlation_id": "corr_test_123",
                "details": {},
            }
        }


def test_internal_error_payload_omits_sensitive_internals() -> None:
    """InternalServerError produces a generic message without exposing stack traces or SQL."""
    exc = InternalServerError()
    payload = exc.to_response_payload("corr_err_1")
    serialized = str(payload).lower()
    assert "select " not in serialized
    assert "traceback" not in serialized
    assert "password" not in serialized
    assert payload["error"]["message"] == "An unexpected internal error occurred."
