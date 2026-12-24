"""Pure outcome mapping rules separating definitive outcomes from uncertain failures.

Strict invariants:
- ``AdapterOutcome.FAILED`` maps to ``ExecutionState.FAILED`` ONLY because the contract
  defines ``FAILED`` as authoritative provider-confirmed failure with ZERO side effect.
- ``TIMEOUT``, ``UNKNOWN``, malformed results, and unexpected exceptions ALWAYS map to
  ``ExecutionState.UNKNOWN`` (with ``set_execution_completed_at=False``).
- ``ExecutionAttempt.completed_at`` is ALWAYS set when an attempt leaves ``STARTED``.
- ``AdapterResult.retryable`` is ignored completely and never authorizes a retry.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.enums import ActionState, ExecutionAttemptStatus, ExecutionState
from app.modules.execution.adapters.base import AdapterOutcome, AdapterResult


@dataclass(frozen=True, slots=True)
class MappedOutcome:
    """Target database states and audit event for a finalized execution attempt."""

    attempt_status: ExecutionAttemptStatus
    execution_status: ExecutionState
    action_status: ActionState
    audit_event_type: str
    set_execution_completed_at: bool
    description: str


def map_adapter_result(result: AdapterResult) -> MappedOutcome:
    """Map a validated AdapterResult to consistent Attempt/Execution/Action states."""
    if not isinstance(result, AdapterResult) or not isinstance(result.outcome, AdapterOutcome):
        return MappedOutcome(
            attempt_status=ExecutionAttemptStatus.UNKNOWN,
            execution_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            audit_event_type="execution.outcome_unknown",
            set_execution_completed_at=False,
            description="Execution adapter returned a malformed result; outcome is UNKNOWN.",
        )

    if result.outcome is AdapterOutcome.SUCCEEDED:
        return MappedOutcome(
            attempt_status=ExecutionAttemptStatus.SUCCEEDED,
            execution_status=ExecutionState.SUCCEEDED,
            action_status=ActionState.COMPLETED,
            audit_event_type="execution.succeeded",
            set_execution_completed_at=True,
            description="Execution confirmed successful by adapter.",
        )

    if result.outcome is AdapterOutcome.FAILED:
        return MappedOutcome(
            attempt_status=ExecutionAttemptStatus.FAILED,
            execution_status=ExecutionState.FAILED,
            action_status=ActionState.FAILED,
            audit_event_type="execution.failed",
            set_execution_completed_at=True,
            description="Execution definitively failed without side effects.",
        )

    if result.outcome is AdapterOutcome.TIMEOUT:
        return MappedOutcome(
            attempt_status=ExecutionAttemptStatus.TIMEOUT,
            execution_status=ExecutionState.UNKNOWN,
            action_status=ActionState.EXECUTING,
            audit_event_type="execution.outcome_unknown",
            set_execution_completed_at=False,
            description="Execution timed out; outcome is UNKNOWN pending reconciliation.",
        )

    return MappedOutcome(
        attempt_status=ExecutionAttemptStatus.UNKNOWN,
        execution_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        audit_event_type="execution.outcome_unknown",
        set_execution_completed_at=False,
        description="Execution outcome is UNKNOWN pending reconciliation.",
    )


def unknown_result_for_exception(exc: Exception) -> AdapterResult:
    """Convert any unexpected adapter exception into a safe UNKNOWN result (never leaks str)."""
    return AdapterResult(
        outcome=AdapterOutcome.UNKNOWN,
        error_type=exc.__class__.__name__,
        error_message="Unexpected execution adapter error; outcome is UNKNOWN.",
    )
