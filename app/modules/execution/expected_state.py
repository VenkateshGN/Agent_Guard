"""Deterministic internal expected-state builder for post-execution verification.

The adapter MUST compare actual downstream state against the expected state derived here;
it never defines expected outcomes itself. Incomplete expected state never produces VERIFIED.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import Any

_CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")
_PAYMENT_INTENT_PATTERN = re.compile(r"^pi_[A-Za-z0-9_]{6,120}$")
_CHARGE_PATTERN = re.compile(r"^ch_[A-Za-z0-9_]{6,120}$")


class ExpectedStateStatus(StrEnum):
    """Classification returned by ``build_expected_state()``."""

    READY = "READY"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNSUPPORTED = "UNSUPPORTED"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True, slots=True)
class ExpectedStateResult:
    """Result of deriving expected downstream state from ActionRequest and Execution data."""

    status: ExpectedStateStatus
    expected_state: dict[str, Any]
    missing_or_invalid_fields: tuple[str, ...] = ()

    @property
    def allowed_fields(self) -> frozenset[str]:
        """Strict allowlist of field names permitted in VerificationResult."""
        return frozenset(self.expected_state.keys())


def _normalize_amount(value: Any) -> str | None:
    """Validate finite non-negative non-bool numeric amount and format deterministically."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            return None
        dec = Decimal(str(value))
    elif isinstance(value, Decimal):
        if not value.is_finite():
            return None
        dec = value
    else:
        return None
    if dec < 0:
        return None
    normalized = dec.normalize()
    text = format(normalized, "f")
    return "0" if text in ("-0", "") else text


def _validate_optional_currency(payload: dict[str, Any]) -> tuple[str | None, bool]:
    if "currency" not in payload or payload["currency"] is None:
        return None, True
    raw = payload["currency"]
    if not isinstance(raw, str):
        return None, False
    normalized = raw.strip().upper()
    if not _CURRENCY_PATTERN.fullmatch(normalized):
        return None, False
    return normalized, True


def _validate_optional_stripe_target(
    payload: dict[str, Any],
    *,
    field: str,
    pattern: re.Pattern[str],
) -> tuple[str | None, bool]:
    if field not in payload or payload[field] is None:
        return None, True
    raw = payload[field]
    if not isinstance(raw, str) or not pattern.fullmatch(raw):
        return None, False
    return raw, True


def build_expected_state(
    *,
    action_type: str,
    requested_payload: dict[str, Any] | None,
    execution_result: dict[str, Any] | None = None,  # noqa: ARG001
    external_reference: str | None = None,
) -> ExpectedStateResult:
    """Deterministically build expected downstream business state for verification."""
    payload = requested_payload if isinstance(requested_payload, dict) else {}

    if action_type == "inventory.read":
        return ExpectedStateResult(
            status=ExpectedStateStatus.NOT_APPLICABLE,
            expected_state={},
        )

    if action_type == "payment.refund":
        invalid: list[str] = []
        pi_id, pi_ok = _validate_optional_stripe_target(
            payload, field="payment_intent_id", pattern=_PAYMENT_INTENT_PATTERN
        )
        ch_id, ch_ok = _validate_optional_stripe_target(
            payload, field="charge_id", pattern=_CHARGE_PATTERN
        )
        if not pi_ok:
            invalid.append("payment_intent_id")
        if not ch_ok:
            invalid.append("charge_id")
        has_stripe_target = pi_id is not None or ch_id is not None

        order_id_present = "order_id" in payload and payload["order_id"] is not None
        order_id = payload.get("order_id")
        valid_order_id: str | None = None
        if order_id_present:
            if not isinstance(order_id, str) or not order_id.strip():
                invalid.append("order_id")
            else:
                valid_order_id = order_id.strip()
        elif not has_stripe_target:
            invalid.append("order_id")

        amount_str = _normalize_amount(payload.get("amount"))
        if amount_str is None:
            invalid.append("amount")
        currency, currency_ok = _validate_optional_currency(payload)
        if not currency_ok:
            invalid.append("currency")
        if invalid:
            return ExpectedStateResult(
                status=ExpectedStateStatus.INCOMPLETE,
                expected_state={},
                missing_or_invalid_fields=tuple(sorted(invalid)),
            )
        expected: dict[str, Any] = {
            "amount": amount_str,
            "expected_status": "refunded",
        }
        if valid_order_id is not None:
            expected["order_id"] = valid_order_id
        if pi_id is not None:
            expected["payment_intent_id"] = pi_id
        if ch_id is not None:
            expected["charge_id"] = ch_id
        if currency is not None:
            expected["currency"] = currency
        if external_reference is not None:
            expected["external_reference"] = external_reference
        return ExpectedStateResult(status=ExpectedStateStatus.READY, expected_state=expected)

    if action_type == "payment.payout":
        invalid = []
        amount_str = _normalize_amount(payload.get("amount"))
        if amount_str is None:
            invalid.append("amount")
        currency, currency_ok = _validate_optional_currency(payload)
        if not currency_ok:
            invalid.append("currency")
        if invalid:
            return ExpectedStateResult(
                status=ExpectedStateStatus.INCOMPLETE,
                expected_state={},
                missing_or_invalid_fields=tuple(sorted(invalid)),
            )
        expected = {
            "amount": amount_str,
            "expected_status": "settled",
        }
        if currency is not None:
            expected["currency"] = currency
        if external_reference is not None:
            expected["external_reference"] = external_reference
        return ExpectedStateResult(status=ExpectedStateStatus.READY, expected_state=expected)

    return ExpectedStateResult(
        status=ExpectedStateStatus.UNSUPPORTED,
        expected_state={},
    )
