"""Generic ExecutionAdapter protocol, explicit capabilities, outcome & verification enums.

Design invariants:
- Provider ``idempotency_key`` is strictly internal to AgentGuard and adapters.
- ``AdapterOutcome.FAILED`` means authoritative, provider-confirmed failure with ZERO side effect.
- Timeouts, network drops, ambiguous 5xx, malformed responses, and unhandled exceptions MUST
  map to ``TIMEOUT`` or ``UNKNOWN`` (never ``FAILED``).
- ``AdapterResult.retryable`` is informational only and never independently authorizes a retry.
- ``AdapterCapabilities`` uses five explicit flags (all default ``False`` — fail closed).
- ``supports_authoritative_absence=True`` requires bounded request lifetime, no delayed async
  queues, strong read-after-write consistency, adequate key retention, and reconciliation timing.
- Verification compares actual downstream state against internally derived ``expected_state``.
  ``safe_summary`` is never persisted to audit events or exposed via APIs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID


class AdapterOutcome(StrEnum):
    """Outcome reported by an execution adapter for a single attempt."""

    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    UNKNOWN = "UNKNOWN"


class ReconciliationOutcome(StrEnum):
    """Outcome reported by an adapter when looking up a prior invocation."""

    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    ABSENT = "ABSENT"
    INDETERMINATE = "INDETERMINATE"


class VerificationOutcome(StrEnum):
    """Outcome of independent post-execution downstream state verification."""

    VERIFIED = "VERIFIED"
    DISCREPANCY = "DISCREPANCY"
    UNAVAILABLE = "UNAVAILABLE"
    INDETERMINATE = "INDETERMINATE"


class VerificationReasonCode(StrEnum):
    """Closed allowlist of safe verification discrepancy reason codes."""

    STATUS_MISMATCH = "STATUS_MISMATCH"
    AMOUNT_MISMATCH = "AMOUNT_MISMATCH"
    CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
    TARGET_MISMATCH = "TARGET_MISMATCH"
    ORDER_ID_MISMATCH = "ORDER_ID_MISMATCH"
    RECORD_NOT_FOUND = "RECORD_NOT_FOUND"
    DUPLICATE_EFFECT_DETECTED = "DUPLICATE_EFFECT_DETECTED"
    UNEXPECTED_STATE = "UNEXPECTED_STATE"


@dataclass(frozen=True, slots=True)
class VerificationDiscrepancy:
    """One reported mismatch between expected and actual downstream state."""

    field_name: str
    reason_code: VerificationReasonCode
    # Accepted for adapter ergonomics only; NEVER persisted or exposed in audit events/APIs.
    safe_summary: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class VerificationCommand:
    """Immutable command dispatched to ExecutionAdapter.verify() outside any DB transaction."""

    execution_id: UUID
    action_id: UUID
    action_type: str
    agent_environment: str
    external_reference: str | None
    expected_state: dict[str, Any] = field(repr=False)
    idempotency_key: str = field(repr=False)
    correlation_id: str
    timeout_seconds: float

    def __repr__(self) -> str:
        return (
            f"VerificationCommand(execution_id={self.execution_id!s}, "
            f"action_id={self.action_id!s}, action_type={self.action_type!r}, "
            f"idempotency_key='[REDACTED]')"
        )


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Structured result returned by ExecutionAdapter.verify()."""

    outcome: VerificationOutcome
    checked_fields: tuple[str, ...] = ()
    discrepancies: tuple[VerificationDiscrepancy, ...] = ()
    error_type: str | None = None
    error_message: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    """Explicit provider guarantees controlling future reconciliation and safe same-key retry."""

    supports_outcome_lookup: bool = False
    supports_authoritative_absence: bool = False
    supports_retry_after_absent: bool = False
    supports_retry_after_failed: bool = False
    supports_outcome_verification: bool = False

    def __post_init__(self) -> None:
        if self.supports_authoritative_absence and not self.supports_outcome_lookup:
            raise ValueError("supports_authoritative_absence requires supports_outcome_lookup.")
        if self.supports_retry_after_absent and not self.supports_authoritative_absence:
            raise ValueError("supports_retry_after_absent requires supports_authoritative_absence.")


@dataclass(frozen=True, slots=True)
class ExecutionCommand:
    """Immutable command dispatched to an ExecutionAdapter outside any DB transaction."""

    execution_id: UUID
    attempt_id: UUID
    attempt_number: int
    action_id: UUID
    agent_id: UUID
    agent_environment: str
    action_type: str
    payload: dict[str, Any] = field(repr=False)
    context: dict[str, Any] = field(repr=False)
    idempotency_key: str = field(repr=False)
    correlation_id: str
    timeout_seconds: float

    def __repr__(self) -> str:
        return (
            f"ExecutionCommand(execution_id={self.execution_id!s}, "
            f"attempt_id={self.attempt_id!s}, attempt_number={self.attempt_number}, "
            f"action_type={self.action_type!r}, idempotency_key='[REDACTED]')"
        )


@dataclass(frozen=True, slots=True)
class AdapterResult:
    """Structured result returned by an ExecutionAdapter for one attempt."""

    outcome: AdapterOutcome
    external_reference: str | None = None
    result_summary: dict[str, Any] = field(default_factory=dict)
    error_type: str | None = None
    error_message: str | None = None
    response_metadata: dict[str, Any] = field(default_factory=dict)
    # Informational diagnostic metadata only — NEVER independently authorizes a retry.
    retryable: bool = False


class ExecutionAdapter(Protocol):
    """Contract implemented by all external-system execution adapters."""

    name: str
    capabilities: AdapterCapabilities

    def supports(self, action_type: str) -> bool:
        """Return True if this adapter handles ``action_type``."""
        ...

    def execute(self, command: ExecutionCommand) -> AdapterResult:
        """Execute one attempt synchronously outside any database transaction."""
        ...

    def reconcile(
        self,
        *,
        idempotency_key: str,
        external_reference: str | None,
        timeout_seconds: float | None = None,
    ) -> ReconciliationOutcome:
        """Look up the outcome of an earlier invocation outside any DB transaction."""
        ...

    def verify(self, command: VerificationCommand) -> VerificationResult:
        """Verify actual downstream business state against internally derived expected_state."""
        ...
