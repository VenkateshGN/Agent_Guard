"""Protected refund tool and bounded polling helpers reusing AgentGuard's SDK & LangGraph layer.

Critical boundaries:
- ZERO local payment/Stripe execution callables exist in this module.
- All refunds are submitted and executed strictly through AgentGuard REST APIs.
- Caller idempotency keys are validated once and never regenerated on resume or failure.
- Polling is strictly bounded; pending approvals never get bypassed.
- ``UNKNOWN`` outcomes are inspected read-only (diagnosis + recovery decisions) and NEVER retried.
"""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
for _path in (str(_ROOT), _SDK_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from agentguard import (  # noqa: E402
    AgentGuardClient,
    AgentGuardSDKError,
    AgentGuardTransportError,
    Evaluation,
)

from integrations.langgraph import ProtectedTool, ProtectedToolResult  # noqa: E402

REFUND_ACTION_TYPE = "payment.refund"
REFUND_TOOL_NAME = "Customer Refund"
REFUND_ADAPTER_REF = "stripe-refund-test"

_PAYMENT_INTENT_RE = re.compile(r"^pi_[A-Za-z0-9_]{6,120}$")
_CHARGE_RE = re.compile(r"^ch_[A-Za-z0-9_]{6,120}$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_ORDER_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

RefundReason = Literal["duplicate", "fraudulent", "requested_by_customer"]


class RefundRequest(BaseModel):
    """Strictly validated customer refund request prepared by the external agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    order_id: str
    amount: int = Field(ge=1, description="Refund amount in minor currency units (e.g., cents).")
    currency: str = "USD"
    payment_intent_id: str | None = None
    charge_id: str | None = None
    reason: RefundReason = "requested_by_customer"

    @field_validator("amount", mode="before")
    @classmethod
    def reject_bool_or_non_int(cls, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("amount must be a positive integer in minor currency units.")
        return value

    @field_validator("currency", mode="before")
    @classmethod
    def normalize_currency(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("currency must be a 3-letter ISO 4217 code.")
        upper = value.strip().upper()
        if not _CURRENCY_RE.fullmatch(upper):
            raise ValueError("currency must be a 3-letter ISO 4217 code.")
        return upper

    @field_validator("order_id")
    @classmethod
    def validate_order_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _ORDER_ID_RE.fullmatch(cleaned):
            raise ValueError("Invalid order_id format.")
        return cleaned

    @field_validator("payment_intent_id")
    @classmethod
    def validate_payment_intent(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _PAYMENT_INTENT_RE.fullmatch(value):
            raise ValueError("Invalid payment_intent_id format.")
        return value

    @field_validator("charge_id")
    @classmethod
    def validate_charge(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _CHARGE_RE.fullmatch(value):
            raise ValueError("Invalid charge_id format.")
        return value

    @model_validator(mode="after")
    def require_exactly_one_target(self) -> RefundRequest:
        if (self.payment_intent_id is not None) == (self.charge_id is not None):
            raise ValueError("Provide exactly one of payment_intent_id or charge_id.")
        return self

    def to_action_payload(self) -> dict[str, Any]:
        """Serialize strictly to AgentGuard's ``payment.refund`` payload schema."""
        payload: dict[str, Any] = {
            "order_id": self.order_id,
            "amount": self.amount,
            "currency": self.currency,
            "reason": self.reason,
        }
        if self.payment_intent_id is not None:
            payload["payment_intent_id"] = self.payment_intent_id
        else:
            payload["charge_id"] = self.charge_id
        return payload


class RefundTool:
    """Thin wrapper over ``integrations.langgraph.ProtectedTool`` for ``payment.refund``."""

    def __init__(self, client: AgentGuardClient) -> None:
        self._client = client
        self._tool = ProtectedTool(
            client=client,
            action_type=REFUND_ACTION_TYPE,
            tool_name=REFUND_TOOL_NAME,
            adapter_ref=REFUND_ADAPTER_REF,
            description="Customer refund requested by external LangGraph support agent.",
        )

    def submit_and_evaluate(
        self,
        *,
        refund: RefundRequest,
        idempotency_key: str,
        context: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> tuple[ProtectedToolResult | None, Evaluation | None]:
        """Submit and evaluate a refund request via AgentGuard without executing it yet."""
        return self._tool.submit_and_evaluate(
            requested_payload=refund.to_action_payload(),
            idempotency_key=idempotency_key,
            context=context or {},
            correlation_id=correlation_id,
        )


@dataclass(frozen=True, slots=True)
class ApprovalPollResult:
    """Outcome of bounded polling while waiting for human approval decision."""

    action_status: str
    approval_id: str | None
    approval_status: str | None
    polls_performed: int
    timed_out: bool
    error_code: str | None = None
    error_message: str | None = None


def poll_action_until_decided(
    client: AgentGuardClient,
    *,
    action_id: UUID | str,
    max_attempts: int,
    poll_interval_seconds: float,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> ApprovalPollResult:
    """Poll AgentGuard action/evaluation endpoints until leaving ``AWAITING_APPROVAL``.

    Strictly bounded by ``max_attempts``. Never bypasses approval and never retries mutating calls.
    """
    polls = 0
    last_status = "AWAITING_APPROVAL"
    last_approval_id: str | None = None
    last_approval_status: str | None = "PENDING"

    for attempt in range(max_attempts):
        polls += 1
        try:
            action = client.actions.get(action_id)
            evaluation = client.actions.get_evaluation(action_id)
        except AgentGuardTransportError as exc:
            return ApprovalPollResult(
                action_status="UNKNOWN",
                approval_id=last_approval_id,
                approval_status=last_approval_status,
                polls_performed=polls,
                timed_out=False,
                error_code=exc.code,
                error_message=exc.message,
            )
        except AgentGuardSDKError as exc:
            return ApprovalPollResult(
                action_status=last_status,
                approval_id=last_approval_id,
                approval_status=last_approval_status,
                polls_performed=polls,
                timed_out=False,
                error_code=exc.code,
                error_message=exc.message,
            )

        last_status = action.status
        if evaluation.approval is not None:
            last_approval_id = str(evaluation.approval.id)
            last_approval_status = evaluation.approval.status

        if action.status != "AWAITING_APPROVAL":
            return ApprovalPollResult(
                action_status=action.status,
                approval_id=last_approval_id,
                approval_status=last_approval_status,
                polls_performed=polls,
                timed_out=False,
            )

        if attempt + 1 < max_attempts and poll_interval_seconds > 0:
            sleep_fn(poll_interval_seconds)

    return ApprovalPollResult(
        action_status=last_status,
        approval_id=last_approval_id,
        approval_status=last_approval_status,
        polls_performed=polls,
        timed_out=True,
    )


@dataclass(frozen=True, slots=True)
class UnknownOutcomeSummary:
    """Read-only diagnosis and recovery status retrieved after an ``UNKNOWN`` execution."""

    diagnosis_category: str | None = None
    diagnosis_certainty: str | None = None
    may_have_executed: bool | None = None
    recovery_decision_id: str | None = None
    recovery_action: str | None = None
    recovery_status: str | None = None
    error_code: str | None = None


def inspect_unknown_outcome(
    client: AgentGuardClient,
    *,
    execution_id: UUID | str,
    request_recovery_decision: bool = False,
) -> UnknownOutcomeSummary:
    """Inspect diagnosis and recovery status for an ``UNKNOWN`` execution without retrying.

    When ``request_recovery_decision=True``, asks AgentGuard's Recovery Engine to evaluate and
    record a decision (never executes recovery).
    """
    diag_category: str | None = None
    diag_certainty: str | None = None
    may_have_executed: bool | None = None
    rec_id: str | None = None
    rec_action: str | None = None
    rec_status: str | None = None
    error_code: str | None = None

    try:
        diagnosis = client.executions.get_diagnosis(execution_id)
        diag_category = diagnosis.category
        diag_certainty = diagnosis.certainty
        may_have_executed = diagnosis.may_have_executed
    except AgentGuardSDKError as exc:
        error_code = exc.code

    try:
        decisions = client.recovery.list_decisions(execution_id).items
        if not decisions and request_recovery_decision:
            created = client.recovery.create_decision(execution_id)
            decisions = [created]
        if decisions:
            latest = decisions[0]
            rec_id = str(latest.id)
            rec_action = latest.recovery_action
            rec_status = latest.status
    except AgentGuardSDKError as exc:
        if error_code is None:
            error_code = exc.code

    return UnknownOutcomeSummary(
        diagnosis_category=diag_category,
        diagnosis_certainty=diag_certainty,
        may_have_executed=may_have_executed,
        recovery_decision_id=rec_id,
        recovery_action=rec_action,
        recovery_status=rec_status,
        error_code=error_code,
    )
