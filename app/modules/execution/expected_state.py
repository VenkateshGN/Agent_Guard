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
    if not isinstance(raw, str) or not _CURRENCY_PATTERN.fullmatch(raw):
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
        order_id = payload.get("order_id")
        if not isinstance(order_id, str) or not order_id.strip():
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
            "order_id": order_id.strip(),
            "amount": amount_str,
            "expected_status": "refunded",
        }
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
