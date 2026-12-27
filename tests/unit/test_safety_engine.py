"""Unit tests for the pure, deterministic Action Safety Engine (Week 3, Step 3B)."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

import pytest

from app.modules.safety import (
    ActionTypeRegistry,
    ActionTypeSpec,
    evaluate_safety,
)
from app.modules.safety.secrets import is_sensitive_field_name, tokenize_field_name


@dataclass
class FakeAction:
    """Lightweight ActionLike test double matching ActionRequest's relevant fields."""

    action_type: str = "payment.refund"
    name: str = "Refund order #1001"
    description: str | None = "Customer returned damaged item"
    requested_payload: dict[str, Any] = field(
        default_factory=lambda: {"order_id": "ord_1001", "amount": 49.99, "currency": "USD"}
    )
    context: dict[str, Any] = field(default_factory=lambda: {"ticket_id": "tkt_1"})


def test_valid_ordinary_action_passes() -> None:
    """Well-formed known action passes universal safety and structural checks."""
    action = FakeAction()
    result = evaluate_safety(action)
    assert result.passed is True
    assert result.findings == ()
    assert result.reason_codes == ()
    assert result.action_type_spec_found is True


def test_missing_required_fields_for_registered_spec() -> None:
    """Registered ActionTypeSpec enforces required payload and context fields."""
    custom_registry = ActionTypeRegistry(
        specs=(
            ActionTypeSpec(
                action_type="order.cancel",
                required_payload_fields=("order_id", "meta.reason"),
                required_context_fields=("ticket_id",),
            ),
        )
    )
    action = FakeAction(
        action_type="order.cancel",
        requested_payload={"order_id": "   ", "meta": {}},
        context={},
    )
    result = evaluate_safety(action, registry=custom_registry)
    assert result.passed is False
    assert result.action_type_spec_found is True
    assert set(result.reason_codes) == {
        "MISSING_REQUIRED_PAYLOAD_FIELD",
        "MISSING_REQUIRED_CONTEXT_FIELD",
    }
    paths = {f.path for f in result.findings}
    assert paths == {
        "requested_payload.order_id",
        "requested_payload.meta.reason",
        "context.ticket_id",
    }


@pytest.mark.parametrize(
    "bad_amount",
    [float("nan"), float("inf"), float("-inf"), Decimal("NaN"), Decimal("Infinity")],
)
def test_non_finite_numeric_values_rejected(bad_amount: float | Decimal) -> None:
    """NaN and Infinity (float or Decimal) are rejected deterministically."""
    action = FakeAction(requested_payload={"order_id": "ord_1", "amount": bad_amount})
    result = evaluate_safety(action)
    assert result.passed is False
    assert "NON_FINITE_NUMBER" in result.reason_codes


def test_negative_zero_and_bool_amount_handling() -> None:
    """Sign rules belong to ActionTypeSpec; universal checks validate numeric validity only."""
    # Default payment specs enforce non-negative amounts.
    neg_refund = evaluate_safety(
        FakeAction(action_type="payment.refund", requested_payload={"order_id": "o1", "amount": -1})
    )
    assert neg_refund.passed is False
    assert "NON_POSITIVE_AMOUNT" in neg_refund.reason_codes

    neg_payout = evaluate_safety(
        FakeAction(action_type="payment.payout", requested_payload={"amount": -0.01})
    )
    assert neg_payout.passed is False
    assert "NEGATIVE_AMOUNT" in neg_payout.reason_codes

    # payment.refund requires a strictly positive amount (zero and missing must fail closed).
    zero_refund = evaluate_safety(
        FakeAction(action_type="payment.refund", requested_payload={"order_id": "o1", "amount": 0})
    )
    assert zero_refund.passed is False
    assert "NON_POSITIVE_AMOUNT" in zero_refund.reason_codes

    missing_refund_amt = evaluate_safety(
        FakeAction(action_type="payment.refund", requested_payload={"order_id": "o1"})
    )
    assert missing_refund_amt.passed is False
    assert "MISSING_REQUIRED_PAYLOAD_FIELD" in missing_refund_amt.reason_codes

    # Zero is still accepted where the specification allows non-negative amounts.
    zero_payout = evaluate_safety(
        FakeAction(action_type="payment.payout", requested_payload={"amount": 0})
    )
    assert zero_payout.passed is True

    # Actions without an applicable amount rule (e.g., inventory.read) allow negative amounts.
    adj_without_spec = evaluate_safety(
        FakeAction(action_type="inventory.read", requested_payload={"amount": -5})
    )
    assert adj_without_spec.passed is True

    # Booleans as amount remain universally invalid even without a registered spec.
    bool_amt = evaluate_safety(FakeAction(requested_payload={"order_id": "o1", "amount": True}))
    assert bool_amt.passed is False
    assert "INVALID_AMOUNT_TYPE" in bool_amt.reason_codes
    unknown_bool_amt = evaluate_safety(
        FakeAction(action_type="ledger.adjust", requested_payload={"amount": False})
    )
    assert unknown_bool_amt.passed is False
    assert "INVALID_AMOUNT_TYPE" in unknown_bool_amt.reason_codes

    # Strictly positive spec rejects zero only when explicitly configured on a spec.
    pos_registry = ActionTypeRegistry(
        specs=(
            ActionTypeSpec(
                action_type="payment.transfer",
                strictly_positive_amount_fields=("transfer.amount",),
            ),
        )
    )
    pos_zero = evaluate_safety(
        FakeAction(action_type="payment.transfer", requested_payload={"transfer": {"amount": 0}}),
        registry=pos_registry,
    )
    assert pos_zero.passed is False
    assert "NON_POSITIVE_AMOUNT" in pos_zero.reason_codes


@pytest.mark.parametrize(
    "sensitive_key",
    [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apiKey",
        "access_token",
        "accessToken",
        "refresh_token",
        "private_key",
        "clientSecret",
        "client_secret",
        "authorization",
        "cvv",
        "ssn",
        "card_number",
        "cardNumber",
        "nested-api.key",
    ],
)
def test_nested_sensitive_field_names_detected_without_leaking_value(
    sensitive_key: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Sensitive keys at any nesting depth fail without exposing values in findings or logs."""
    caplog.set_level(logging.DEBUG)
    secret_val = "ULTRA_SECRET_DO_NOT_LEAK_99999"
    action = FakeAction(
        action_type="inventory.read",
        requested_payload={"wrapper": [{"inner": {sensitive_key: secret_val}}]},
    )
    result = evaluate_safety(action)
    assert result.passed is False
    assert "SENSITIVE_KEY_DETECTED" in result.reason_codes
    assert f"requested_payload.wrapper[0].inner.{sensitive_key}" in {
        f.path for f in result.findings
    }
    assert secret_val not in repr(result)
    assert secret_val not in caplog.text


@pytest.mark.parametrize(
    "credential_value",
    [
        "ag_dev_123456789.abcdefghijklmnopqrstuvwxyz0123456789",
        "ag_prd_abcdef012",
        "sk_" + "live_" + "51NexampleSecretKeyValue123456",
        "sk_" + "test_" + "51NexampleSecretKeyValue123456",
        "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz123456",
        "AK" + "IA" + "IOSFODNN7EXAMPLE",
        "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...",
        "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "Basic dXNlcjpzZWNyZXRwYXNzd29yZA==",
    ],
)
def test_credential_value_patterns_detected_without_echo(
    credential_value: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """High-confidence secret values in payload, context, or description are caught safely."""
    caplog.set_level(logging.DEBUG)
    action = FakeAction(
        action_type="inventory.read",
        requested_payload={"note": credential_value},
    )
    result = evaluate_safety(action)
    assert result.passed is False
    assert "SENSITIVE_VALUE_DETECTED" in result.reason_codes
    assert credential_value not in repr(result)
    assert credential_value not in caplog.text

    desc_action = FakeAction(action_type="inventory.read", description=credential_value)
    desc_result = evaluate_safety(desc_action)
    assert desc_result.passed is False
    assert desc_result.findings[0].path == "description"
    assert credential_value not in repr(desc_result)


@pytest.mark.parametrize(
    "benign_key",
    [
        "author",
        "monkey",
        "token_count",
        "key_count",
        "payload_key_count",
        "max_token_limit",
        "auth_enabled",
        "currency",
        "order_id",
        "keyboard_layout",
    ],
)
def test_benign_field_names_do_not_trigger_false_positives(benign_key: str) -> None:
    """Token-normalized matching avoids naive substring false positives."""
    assert is_sensitive_field_name(benign_key) is False
    action = FakeAction(
        action_type="inventory.read",
        requested_payload={benign_key: "safe-value"},
    )
    result = evaluate_safety(action)
    assert result.passed is True


def test_tokenize_field_name_handles_camel_and_separators() -> None:
    """Tokenizer splits camelCase, acronyms, dots, hyphens, and underscores."""
    assert tokenize_field_name("clientSecretKey") == ("client", "secret", "key")
    assert tokenize_field_name("XMLHttpAPIKey") == ("xml", "http", "api", "key")
    assert tokenize_field_name("user.auth-token") == ("user", "auth", "token")


def test_unknown_action_type_still_runs_universal_checks() -> None:
    """Unknown action types run universal checks only and receive no invented amount sign rules."""
    safe_unknown = FakeAction(
        action_type="crm.update_ticket",
        requested_payload={"ticket_id": "tkt_5", "note": "Updated status", "amount": -5},
    )
    ok_res = evaluate_safety(safe_unknown)
    assert ok_res.passed is True
    assert ok_res.action_type_spec_found is False

    bad_unknown = FakeAction(
        action_type="crm.update_ticket",
        requested_payload={"target": "   ", "amount": float("inf")},
    )
    bad_res = evaluate_safety(bad_unknown)
    assert bad_res.passed is False
    assert bad_res.action_type_spec_found is False
    assert set(bad_res.reason_codes) == {"INVALID_TARGET", "NON_FINITE_NUMBER"}


def test_malformed_structures_control_chars_and_deep_nesting() -> None:
    """Reject non-dict payloads, unsupported types, control chars, and excessive nesting."""
    deep: dict[str, Any] = {"leaf": 1}
    for _ in range(40):
        deep = {"nested": deep}

    bad_actions = [
        (FakeAction(requested_payload="not-a-dict"), "INVALID_PAYLOAD_TYPE"),  # type: ignore[arg-type]
        (FakeAction(context=["not", "a", "dict"]), "INVALID_CONTEXT_TYPE"),  # type: ignore[arg-type]
        (
            FakeAction(
                action_type="inventory.read",
                requested_payload={"bad": object()},
            ),
            "INVALID_VALUE_TYPE",
        ),
        (
            FakeAction(
                action_type="inventory.read",
                requested_payload={"note": "hello\x00world"},
            ),
            "UNSAFE_CONTROL_CHAR",
        ),
        (
            FakeAction(action_type="inventory.read", name="bad\nname"),
            "UNSAFE_CONTROL_CHAR",
        ),
        (
            FakeAction(action_type="inventory.read", requested_payload=deep),
            "MAX_DEPTH_EXCEEDED",
        ),
        (
            FakeAction(action_type="BAD TYPE", requested_payload={}),
            "INVALID_ACTION_TYPE",
        ),
    ]
    for action, expected_code in bad_actions:
        result = evaluate_safety(action)
        assert result.passed is False
        assert expected_code in result.reason_codes


def test_evaluate_safety_is_strictly_deterministic() -> None:
    """Repeated evaluations of the same action produce identical ordered results."""
    synthetic_test_key = "sk_" + "test_" + "1234567890abcdef"
    action = FakeAction(
        action_type="payment.refund",
        requested_payload={"amount": -10, "target": "", "apiKey": synthetic_test_key},
    )
    first = evaluate_safety(action)
    second = evaluate_safety(action)
    assert first == second
    assert first.passed is False
