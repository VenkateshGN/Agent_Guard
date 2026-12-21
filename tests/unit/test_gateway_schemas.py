"""Unit tests for Gateway Pydantic v2 schemas, byte limits, and header validators."""

import pytest
from pydantic import ValidationError

from app.modules.gateway.schemas import (
    ActionSubmitRequest,
    validate_correlation_id,
    validate_idempotency_key,
)


def test_valid_action_submit_request() -> None:
    """Valid payload passes strict schema validation and trims outer whitespace."""
    req = ActionSubmitRequest(
        action_type="  payment.refund  ",
        name="  Refund order #1001  ",
        description="  Damaged item  ",
        requested_payload={"order_id": "ord_1001", "amount": 49.99},
        context={"channel": "support"},
    )
    assert req.action_type == "payment.refund"
    assert req.name == "Refund order #1001"
    assert req.description == "Damaged item"


@pytest.mark.parametrize(
    "bad_type",
    ["", "   ", "Payment.Refund", "123.action", "bad action", "bad/action", "a" * 121],
)
def test_invalid_action_types_rejected(bad_type: str) -> None:
    """action_type must be 1-120 lowercase identifier chars matching ^[a-z][a-z0-9._-]*$."""
    with pytest.raises(ValidationError):
        ActionSubmitRequest(action_type=bad_type, name="Valid name")


def test_missing_required_fields_rejected() -> None:
    """Missing action_type or name raises ValidationError."""
    with pytest.raises(ValidationError):
        ActionSubmitRequest(name="Only name")
    with pytest.raises(ValidationError):
        ActionSubmitRequest(action_type="order.cancel")


@pytest.mark.parametrize("forbidden_field", ["agent_id", "status", "policy_snapshot", "extra"])
def test_extra_forbidden_fields_rejected(forbidden_field: str) -> None:
    """Callers cannot spoof internal governance fields such as agent_id or status."""
    data = {
        "action_type": "order.cancel",
        "name": "Cancel order",
        forbidden_field: "spoofed",
    }
    with pytest.raises(ValidationError):
        ActionSubmitRequest(**data)


def test_payload_and_context_enforce_serialized_utf8_byte_limits() -> None:
    """Limits apply to UTF-8 serialized JSON bytes, not just Python string character length."""
    # Each emoji is 1 Python char but 4 UTF-8 bytes; 17_000 chars = ~68_000 bytes > 65_536 limit.
    multibyte_payload = {"note": "🚀" * 17_000}
    with pytest.raises(ValidationError, match="exceeds limit"):
        ActionSubmitRequest(
            action_type="notify.send",
            name="Big unicode payload",
            requested_payload=multibyte_payload,
        )

    oversized_context = {"data": "x" * 17_000}
    with pytest.raises(ValidationError, match="exceeds limit"):
        ActionSubmitRequest(
            action_type="notify.send",
            name="Big context",
            context=oversized_context,
        )


@pytest.mark.parametrize("bad_number", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_json_numbers_rejected(bad_number: float) -> None:
    """NaN and Infinity are rejected before reaching PostgreSQL JSONB."""
    with pytest.raises(ValidationError, match="Non-finite JSON numbers"):
        ActionSubmitRequest(
            action_type="payment.charge",
            name="Bad float",
            requested_payload={"amount": bad_number},
        )


def test_validate_correlation_id() -> None:
    """Correlation ID validator enforces 1-128 safe header characters."""
    assert validate_correlation_id("corr_123.abc:xyz-1") == "corr_123.abc:xyz-1"
    for bad in ("", "   ", "has space", "bad\r\ninjection", "a" * 129, "bad;drop"):
        with pytest.raises(ValueError):
            validate_correlation_id(bad)


def test_validate_idempotency_key() -> None:
    """Idempotency-Key validator requires 1-255 chars without control characters."""
    assert validate_idempotency_key("  idem-123  ") == "idem-123"
    for bad in (None, "", "   ", "a" * 256, "bad\nkey"):
        with pytest.raises(ValueError):
            validate_idempotency_key(bad)
