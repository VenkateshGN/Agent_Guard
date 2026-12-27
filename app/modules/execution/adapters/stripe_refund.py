"""Stripe Test Mode refund adapter for AgentGuard (Week 7 Step 7D).

Security & distributed-systems invariants:
- Stripe Test Mode ONLY (rejects ``sk_live_`` / ``rk_live_`` or non-test keys fail closed).
- Uses ``httpx`` directly with explicit connect/read/write/pool timeouts and ZERO auto-retries.
- Sends AgentGuard's stable ``executions.idempotency_key`` as Stripe ``Idempotency-Key``.
  Never generates random keys or accepts caller payload overrides.
- Conservative ``AdapterCapabilities``:
    * ``supports_outcome_lookup = True`` (direct GET /v1/refunds/{re_...} when known)
    * ``supports_authoritative_absence = False`` (unknown refund ID != non-execution!)
    * ``supports_retry_after_absent = False``
    * ``supports_retry_after_failed = False``
    * ``supports_outcome_verification = True`` (GET /v1/refunds/{re_...} checks business state)
- Never prints or logs API keys, Authorization headers, or raw provider error payloads.
- Designed to run inside Step 7C subprocess isolation (does NOT set ``is_in_process_mock``).
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from app.modules.execution.adapters.base import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterResult,
    ExecutionCommand,
    ReconciliationOutcome,
    VerificationCommand,
    VerificationDiscrepancy,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
)

STRIPE_ADAPTER_NAME = "stripe-refund-test"
SUPPORTED_ACTION_TYPE = "payment.refund"
DEFAULT_STRIPE_API_BASE_URL = "https://api.stripe.com"
DEFAULT_MAX_REFUND_AMOUNT_MINOR = 1_000_000

_TEST_KEY_PREFIXES = ("sk_test_", "rk_test_")
_LIVE_KEY_PREFIXES = ("sk_live_", "rk_live_")
_PAYMENT_INTENT_PATTERN = re.compile(r"^pi_[A-Za-z0-9_]{6,120}$")
_CHARGE_PATTERN = re.compile(r"^ch_[A-Za-z0-9_]{6,120}$")
_REFUND_ID_PATTERN = re.compile(r"^re_[A-Za-z0-9_]{6,120}$")
_CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")
_ORDER_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_VALID_REFUND_STATUSES = frozenset({"succeeded", "pending", "failed", "canceled"})

StripeReason = Literal["duplicate", "fraudulent", "requested_by_customer"]


def validate_stripe_test_api_key(raw_key: str) -> str:
    """Validate that a Stripe API key is strictly a Test Mode credential."""
    cleaned = raw_key.strip() if isinstance(raw_key, str) else ""
    if not cleaned:
        raise ValueError("STRIPE_TEST_API_KEY must not be blank.")
    if cleaned.startswith(_LIVE_KEY_PREFIXES):
        raise ValueError("Live-mode Stripe credentials are strictly prohibited.")
    if not cleaned.startswith(_TEST_KEY_PREFIXES):
        raise ValueError("Stripe API key must be a Test Mode key (sk_test_ or rk_test_).")
    if len(cleaned) < 16 or any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Invalid Stripe Test Mode API key format.")
    return cleaned


class StripeRefundPayload(BaseModel):
    """Strictly validated payload for ``payment.refund`` on StripeRefundTestAdapter."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    payment_intent_id: str | None = None
    charge_id: str | None = None
    amount: int = Field(..., ge=1)
    currency: str | None = None
    reason: StripeReason | None = None
    order_id: str | None = None

    @field_validator("amount", mode="before")
    @classmethod
    def reject_bool_or_float_amount(cls, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("amount must be a positive integer in minor currency units.")
        return value

    @field_validator("currency", mode="before")
    @classmethod
    def normalize_currency(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("currency must be a 3-letter ISO 4217 code.")
        upper = value.strip().upper()
        if not _CURRENCY_PATTERN.fullmatch(upper):
            raise ValueError("currency must be a 3-letter ISO 4217 code.")
        return upper

    @field_validator("payment_intent_id")
    @classmethod
    def validate_payment_intent(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _PAYMENT_INTENT_PATTERN.fullmatch(value):
            raise ValueError("Invalid Stripe payment_intent_id format.")
        return value

    @field_validator("charge_id")
    @classmethod
    def validate_charge(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _CHARGE_PATTERN.fullmatch(value):
            raise ValueError("Invalid Stripe charge_id format.")
        return value

    @field_validator("order_id")
    @classmethod
    def validate_order_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _ORDER_ID_PATTERN.fullmatch(value):
            raise ValueError("Invalid order_id format.")
        return value

    @model_validator(mode="after")
    def require_exactly_one_target(self) -> StripeRefundPayload:
        has_pi = self.payment_intent_id is not None
        has_ch = self.charge_id is not None
        if has_pi == has_ch:
            raise ValueError("Provide exactly one of payment_intent_id or charge_id.")
        return self


def _parse_refund_object(response: httpx.Response) -> dict[str, Any] | None:
    try:
        body = response.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    refund_id = body.get("id")
    status = body.get("status")
    if (
        not isinstance(refund_id, str)
        or not _REFUND_ID_PATTERN.fullmatch(refund_id)
        or not isinstance(status, str)
        or status not in _VALID_REFUND_STATUSES
    ):
        return None
    return body


def _is_valid_stripe_error_body(response: httpx.Response) -> tuple[bool, str]:
    try:
        body = response.json()
    except ValueError:
        return False, "StripeHttpError"
    if not isinstance(body, dict):
        return False, "StripeHttpError"
    err = body.get("error")
    if not isinstance(err, dict):
        return False, "StripeHttpError"
    err_type = err.get("type")
    safe_type = (
        re.sub(r"[^A-Za-z0-9_]", "_", err_type)[:64]
        if isinstance(err_type, str) and err_type
        else "StripeAPIError"
    )
    return True, safe_type


def _normalize_minor_amount(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return format(Decimal(value).normalize(), "f") or "0"


class StripeRefundTestAdapter:
    """Production-oriented Stripe Test Mode adapter supporting ``payment.refund`` only."""

    name = STRIPE_ADAPTER_NAME
    capabilities = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=False,
        supports_retry_after_absent=False,
        supports_retry_after_failed=False,
        supports_outcome_verification=True,
    )

    def __init__(
        self,
        *,
        api_key: str,
        api_base_url: str = DEFAULT_STRIPE_API_BASE_URL,
        connect_timeout_seconds: float = 3.0,
        read_timeout_seconds: float = 8.0,
        request_timeout_seconds: float = 10.0,
        max_refund_amount_minor: int = DEFAULT_MAX_REFUND_AMOUNT_MINOR,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = validate_stripe_test_api_key(api_key)
        cleaned_base = api_base_url.strip().rstrip("/")
        if not cleaned_base or not cleaned_base.startswith(("https://", "http://")):
            raise ValueError("Invalid Stripe API base URL.")
        self._api_base_url = cleaned_base
        self._max_amount = max_refund_amount_minor
        self._timeout = httpx.Timeout(
            timeout=request_timeout_seconds,
            connect=connect_timeout_seconds,
            read=read_timeout_seconds,
            write=connect_timeout_seconds,
            pool=connect_timeout_seconds,
        )
        self._transport = transport

    def __repr__(self) -> str:
        return (
            f"StripeRefundTestAdapter(name={self.name!r}, "
            f"api_base_url={self._api_base_url!r}, api_key='[REDACTED]')"
        )

    def supports(self, action_type: str) -> bool:
        return action_type == SUPPORTED_ACTION_TYPE

    def _build_client(self, *, timeout_override: float | None = None) -> httpx.Client:
        timeout = (
            httpx.Timeout(
                timeout=timeout_override,
                connect=min(self._timeout.connect or 3.0, timeout_override),
                read=min(self._timeout.read or 8.0, timeout_override),
                write=min(self._timeout.write or 3.0, timeout_override),
                pool=min(self._timeout.pool or 3.0, timeout_override),
            )
            if timeout_override is not None
            else self._timeout
        )
        # Zero hidden auto-retries; TLS verification always enabled; no redirects.
        return httpx.Client(
            timeout=timeout,
            verify=True,
            follow_redirects=False,
            transport=self._transport,
        )

    def _auth_headers(self, *, idempotency_key: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
        }
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        return headers

    def execute(self, command: ExecutionCommand) -> AdapterResult:
        """Create a Stripe Test Mode refund using AgentGuard's stable idempotency key."""
        try:
            payload = StripeRefundPayload.model_validate(command.payload)
        except ValidationError:
            return AdapterResult(
                outcome=AdapterOutcome.FAILED,
                error_type="InvalidRefundPayload",
                error_message="Refund payload failed strict validation before calling Stripe.",
            )

        if payload.amount > self._max_amount:
            return AdapterResult(
                outcome=AdapterOutcome.FAILED,
                error_type="RefundAmountExceedsLimit",
                error_message="Requested refund amount exceeds configured adapter limit.",
            )

        form_data: dict[str, str] = {
            "metadata[agentguard_execution_id]": str(command.execution_id),
            "metadata[agentguard_action_id]": str(command.action_id),
            "amount": str(payload.amount),
        }
        if payload.payment_intent_id is not None:
            form_data["payment_intent"] = payload.payment_intent_id
        elif payload.charge_id is not None:
            form_data["charge"] = payload.charge_id
        if payload.reason is not None:
            form_data["reason"] = payload.reason
        if payload.order_id is not None:
            form_data["metadata[agentguard_order_id]"] = payload.order_id

        url = f"{self._api_base_url}/v1/refunds"
        try:
            with self._build_client(timeout_override=command.timeout_seconds) as client:
                response = client.post(
                    url,
                    data=form_data,
                    headers=self._auth_headers(idempotency_key=command.idempotency_key),
                )
        except httpx.TimeoutException:
            return AdapterResult(
                outcome=AdapterOutcome.TIMEOUT,
                error_type="StripeTimeoutError",
                error_message="Stripe refund request timed out; outcome is UNKNOWN.",
            )
        except httpx.RequestError:
            return AdapterResult(
                outcome=AdapterOutcome.UNKNOWN,
                error_type="StripeConnectionError",
                error_message="Stripe connection error during refund request; outcome is UNKNOWN.",
            )

        status_code = response.status_code
        if status_code in (200, 201):
            refund = _parse_refund_object(response)
            if refund is None:
                return AdapterResult(
                    outcome=AdapterOutcome.UNKNOWN,
                    error_type="MalformedStripeResponse",
                    error_message="Stripe returned an invalid refund object; outcome is UNKNOWN.",
                )
            refund_id = refund["id"]
            refund_status = refund["status"]
            summary = {
                "adapter": self.name,
                "stripe_status": refund_status,
                "amount": refund.get("amount"),
                "currency": refund.get("currency"),
            }
            if refund_status == "succeeded":
                return AdapterResult(
                    outcome=AdapterOutcome.SUCCEEDED,
                    external_reference=refund_id,
                    result_summary=summary,
                    response_metadata={"http_status": status_code, "stripe_status": refund_status},
                )
            if refund_status == "pending":
                return AdapterResult(
                    outcome=AdapterOutcome.UNKNOWN,
                    external_reference=refund_id,
                    result_summary=summary,
                    error_type="StripeRefundPending",
                    error_message=(
                        "Stripe created the refund with status 'pending'; awaiting settlement."
                    ),
                    response_metadata={"http_status": status_code, "stripe_status": refund_status},
                )
            return AdapterResult(
                outcome=AdapterOutcome.FAILED,
                external_reference=refund_id,
                result_summary=summary,
                error_type=f"StripeRefund{refund_status.title()}",
                error_message=f"Stripe reported refund status '{refund_status}'.",
                response_metadata={"http_status": status_code, "stripe_status": refund_status},
            )

        # Rate limits (429), server errors (5xx), and unexpected codes fail safe to UNKNOWN.
        if status_code == 429:
            return AdapterResult(
                outcome=AdapterOutcome.UNKNOWN,
                error_type="StripeRateLimited",
                error_message="Stripe rate-limited the refund request; outcome is UNKNOWN.",
                response_metadata={"http_status": status_code},
            )
        if status_code >= 500:
            return AdapterResult(
                outcome=AdapterOutcome.UNKNOWN,
                error_type="StripeServerError",
                error_message="Stripe returned a server error; outcome is UNKNOWN.",
                response_metadata={"http_status": status_code},
            )

        # Definitive pre-execution Stripe 4xx rejection with valid Stripe error envelope.
        if status_code in (400, 401, 402, 403, 404):
            valid_err, safe_type = _is_valid_stripe_error_body(response)
            if valid_err:
                return AdapterResult(
                    outcome=AdapterOutcome.FAILED,
                    error_type=safe_type,
                    error_message="Stripe rejected the refund request without creating a refund.",
                    response_metadata={"http_status": status_code},
                )

        return AdapterResult(
            outcome=AdapterOutcome.UNKNOWN,
            error_type="UnexpectedStripeResponse",
            error_message="Unexpected Stripe HTTP response; outcome is UNKNOWN.",
            response_metadata={"http_status": status_code},
        )

    def _retrieve_refund(
        self,
        refund_id: str,
        *,
        timeout_override: float | None = None,
    ) -> tuple[str, dict[str, Any] | None]:
        """Direct GET lookup by known Stripe refund ID (never claims authoritative absence)."""
        if not _REFUND_ID_PATTERN.fullmatch(refund_id):
            return "invalid_id", None
        url = f"{self._api_base_url}/v1/refunds/{refund_id}"
        try:
            with self._build_client(timeout_override=timeout_override) as client:
                response = client.get(url, headers=self._auth_headers())
        except (httpx.TimeoutException, httpx.RequestError):
            return "unavailable", None

        if response.status_code == 404:
            return "not_found", None
        if response.status_code != 200:
            return "unavailable", None
        refund = _parse_refund_object(response)
        if refund is None:
            return "malformed", None
        return "found", refund

    def reconcile(
        self,
        *,
        idempotency_key: str,  # noqa: ARG002 — Stripe lookup requires known refund ID
        external_reference: str | None,
        timeout_seconds: float | None = None,
    ) -> ReconciliationOutcome:
        """Reconcile strictly via known Stripe refund ID; NEVER returns ABSENT."""
        if not external_reference or not _REFUND_ID_PATTERN.fullmatch(external_reference):
            return ReconciliationOutcome.INDETERMINATE

        state, refund = self._retrieve_refund(
            external_reference,
            timeout_override=timeout_seconds,
        )
        if state != "found" or refund is None:
            return ReconciliationOutcome.INDETERMINATE

        refund_status = refund["status"]
        if refund_status == "succeeded":
            return ReconciliationOutcome.SUCCEEDED
        if refund_status in ("failed", "canceled"):
            return ReconciliationOutcome.FAILED
        # pending stays INDETERMINATE until finalized by Stripe.
        return ReconciliationOutcome.INDETERMINATE

    def verify(self, command: VerificationCommand) -> VerificationResult:
        """Verify actual Stripe refund state against AgentGuard's expected_state."""
        refund_id = command.external_reference
        if not refund_id or not _REFUND_ID_PATTERN.fullmatch(refund_id):
            return VerificationResult(
                outcome=VerificationOutcome.INDETERMINATE,
                error_type="MissingRefundId",
            )

        state, refund = self._retrieve_refund(
            refund_id,
            timeout_override=command.timeout_seconds,
        )
        if state == "not_found":
            return VerificationResult(
                outcome=VerificationOutcome.DISCREPANCY,
                checked_fields=("external_reference",),
                discrepancies=(
                    VerificationDiscrepancy(
                        field_name="external_reference",
                        reason_code=VerificationReasonCode.RECORD_NOT_FOUND,
                    ),
                ),
            )
        if state != "found" or refund is None:
            return VerificationResult(
                outcome=VerificationOutcome.UNAVAILABLE,
                error_type="StripeLookupUnavailable",
            )

        refund_status = refund["status"]
        if refund_status == "pending":
            return VerificationResult(
                outcome=VerificationOutcome.INDETERMINATE,
                error_type="StripeRefundPending",
            )
        if refund_status in ("failed", "canceled"):
            return VerificationResult(
                outcome=VerificationOutcome.DISCREPANCY,
                checked_fields=("expected_status",),
                discrepancies=(
                    VerificationDiscrepancy(
                        field_name="expected_status",
                        reason_code=VerificationReasonCode.STATUS_MISMATCH,
                    ),
                ),
            )

        # status == "succeeded" — validate against AgentGuard's expected_state allowlist.
        checked: list[str] = []
        discrepancies: list[VerificationDiscrepancy] = []
        expected = command.expected_state

        if "expected_status" in expected:
            checked.append("expected_status")
            if expected["expected_status"] != "refunded":
                discrepancies.append(
                    VerificationDiscrepancy(
                        field_name="expected_status",
                        reason_code=VerificationReasonCode.STATUS_MISMATCH,
                    )
                )

        if "amount" in expected:
            checked.append("amount")
            actual_amount = _normalize_minor_amount(refund.get("amount"))
            if actual_amount != str(expected["amount"]):
                discrepancies.append(
                    VerificationDiscrepancy(
                        field_name="amount",
                        reason_code=VerificationReasonCode.AMOUNT_MISMATCH,
                    )
                )

        if "currency" in expected:
            checked.append("currency")
            raw_curr = refund.get("currency")
            actual_curr = raw_curr.upper() if isinstance(raw_curr, str) else None
            if actual_curr != expected["currency"]:
                discrepancies.append(
                    VerificationDiscrepancy(
                        field_name="currency",
                        reason_code=VerificationReasonCode.CURRENCY_MISMATCH,
                    )
                )

        if "order_id" in expected:
            checked.append("order_id")
            metadata = refund.get("metadata")
            actual_order = (
                metadata.get("agentguard_order_id") if isinstance(metadata, dict) else None
            )
            if actual_order != expected["order_id"]:
                discrepancies.append(
                    VerificationDiscrepancy(
                        field_name="order_id",
                        reason_code=VerificationReasonCode.ORDER_ID_MISMATCH,
                    )
                )

        if "external_reference" in expected:
            checked.append("external_reference")
            if refund.get("id") != expected["external_reference"]:
                discrepancies.append(
                    VerificationDiscrepancy(
                        field_name="external_reference",
                        reason_code=VerificationReasonCode.TARGET_MISMATCH,
                    )
                )

        if discrepancies:
            return VerificationResult(
                outcome=VerificationOutcome.DISCREPANCY,
                checked_fields=tuple(checked),
                discrepancies=tuple(discrepancies),
            )
        return VerificationResult(
            outcome=VerificationOutcome.VERIFIED,
            checked_fields=tuple(checked),
        )
