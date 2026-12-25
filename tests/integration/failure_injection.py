"""Deterministic test-only FaultInjectingAdapter and recovery invariant helpers (Step 5F).

Capability assumption modeled explicitly:
- When ``deduplicates_by_idempotency_key=True``, repeated invocations carrying the same
  internal ``executions.idempotency_key`` produce at most ONE simulated side effect (modeling
  a provider with strong idempotency guarantees). Real adapters MUST only advertise the
  matching ``AdapterCapabilities`` flags when their backing provider actually enforces them.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import RecoveryDecisionStatus
from app.db.models import (
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
)
from app.modules.execution.adapters.base import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterResult,
    ExecutionCommand,
    ReconciliationOutcome,
    VerificationCommand,
    VerificationOutcome,
    VerificationResult,
)


@dataclass
class FaultScriptStep:
    """One scripted adapter execution response."""

    kind: str  # SUCCEEDED | FAILED | TIMEOUT | UNKNOWN | ACCEPTED_THEN_TIMEOUT | CONNECTION_ERROR
    error_type: str | None = None
    error_message: str | None = None
    external_reference: str | None = None
    response_metadata: dict[str, Any] = field(default_factory=dict)
    result_summary: dict[str, Any] = field(default_factory=dict)
    entered_event: threading.Event | None = None
    release_event: threading.Event | None = None


class FaultInjectingAdapter:
    """Thread-safe scripted ExecutionAdapter modeling real distributed failure boundaries."""

    name = "fault-injecting-test-adapter"
    # In-memory test double uses parent-process barriers/ledgers (not subprocess-serializable).
    is_in_process_mock = True

    def __init__(
        self,
        *,
        supported_action_types: frozenset[str] = frozenset({"payment.refund", "inventory.update"}),
        capabilities: AdapterCapabilities | None = None,
        execute_steps: list[FaultScriptStep] | None = None,
        reconcile_outcomes: list[ReconciliationOutcome] | None = None,
        reconcile_hook: Callable[[str, str | None], None] | None = None,
        verify_resolver: Callable[[VerificationCommand], VerificationResult] | None = None,
        deduplicates_by_idempotency_key: bool = True,
    ) -> None:
        self._supported = frozenset(supported_action_types)
        self.capabilities = capabilities or AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_authoritative_absence=True,
            supports_retry_after_absent=True,
            supports_retry_after_failed=True,
            supports_outcome_verification=True,
        )
        self._execute_steps = list(execute_steps or [])
        self._reconcile_outcomes = list(reconcile_outcomes or [])
        self._reconcile_hook = reconcile_hook
        self._verify_resolver = verify_resolver
        self._dedup = deduplicates_by_idempotency_key
        self._lock = threading.Lock()

        self.execute_calls = 0
        self.reconcile_calls = 0
        self.verify_calls = 0
        self.recorded_keys: list[str] = []
        self.attempt_results: list[str] = []
        self._side_effect_keys: set[str] = set()
        self.side_effect_count = 0
        self._provider_ledger: dict[str, str] = {}

    def supports(self, action_type: str) -> bool:
        return action_type in self._supported

    def record_external_side_effect(self, idempotency_key: str) -> None:
        """Simulate provider-side execution committing (e.g. crash before Phase 3)."""
        with self._lock:
            self._apply_side_effect(idempotency_key)
            self._provider_ledger[idempotency_key] = "SUCCEEDED"

    def _apply_side_effect(self, idempotency_key: str) -> None:
        if self._dedup:
            if idempotency_key not in self._side_effect_keys:
                self._side_effect_keys.add(idempotency_key)
                self.side_effect_count += 1
        else:
            self.side_effect_count += 1

    def execute(self, command: ExecutionCommand) -> AdapterResult:
        with self._lock:
            self.execute_calls += 1
            self.recorded_keys.append(command.idempotency_key)
            step = (
                self._execute_steps.pop(0)
                if self._execute_steps
                else FaultScriptStep(
                    kind="SUCCEEDED",
                    external_reference=f"fi_ref_{command.execution_id.hex[:10]}",
                    result_summary={"status": "completed"},
                )
            )

        if step.entered_event is not None:
            step.entered_event.set()
        if step.release_event is not None:
            assert step.release_event.wait(timeout=5.0), "Timed out waiting for release_event"

        if step.kind == "CONNECTION_ERROR":
            with self._lock:
                self.attempt_results.append("CONNECTION_ERROR")
            raise ConnectionResetError(step.error_message or "simulated connection drop")

        if step.kind == "ACCEPTED_THEN_TIMEOUT":
            with self._lock:
                self._apply_side_effect(command.idempotency_key)
                self._provider_ledger[command.idempotency_key] = "SUCCEEDED"
                self.attempt_results.append("ACCEPTED_THEN_TIMEOUT")
            return AdapterResult(
                outcome=AdapterOutcome.TIMEOUT,
                error_type=step.error_type or "TimeoutError",
                error_message=step.error_message or "Response lost after provider accepted.",
                response_metadata=dict(step.response_metadata),
            )

        if step.kind == "SUCCEEDED":
            with self._lock:
                self._apply_side_effect(command.idempotency_key)
                self._provider_ledger[command.idempotency_key] = "SUCCEEDED"
                self.attempt_results.append("SUCCEEDED")
            return AdapterResult(
                outcome=AdapterOutcome.SUCCEEDED,
                external_reference=step.external_reference
                or f"fi_ref_{command.execution_id.hex[:10]}",
                result_summary=dict(step.result_summary or {"status": "completed"}),
                response_metadata=dict(step.response_metadata),
            )

        if step.kind == "FAILED":
            with self._lock:
                self._provider_ledger.setdefault(command.idempotency_key, "FAILED")
                self.attempt_results.append("FAILED")
            return AdapterResult(
                outcome=AdapterOutcome.FAILED,
                error_type=step.error_type or "VALIDATION_ERROR",
                error_message=step.error_message or "Definitive pre-execution rejection.",
                response_metadata=dict(step.response_metadata),
            )

        if step.kind == "TIMEOUT":
            with self._lock:
                self.attempt_results.append("TIMEOUT")
            return AdapterResult(
                outcome=AdapterOutcome.TIMEOUT,
                error_type=step.error_type or "TimeoutError",
                error_message=step.error_message or "Provider request timed out.",
                response_metadata=dict(step.response_metadata),
            )

        with self._lock:
            self.attempt_results.append("UNKNOWN")
        return AdapterResult(
            outcome=AdapterOutcome.UNKNOWN,
            error_type=step.error_type or "UnknownError",
            error_message=step.error_message or "Provider outcome unknown.",
            response_metadata=dict(step.response_metadata),
        )

    def reconcile(
        self,
        *,
        idempotency_key: str,
        external_reference: str | None = None,
    ) -> ReconciliationOutcome:
        if self._reconcile_hook is not None:
            self._reconcile_hook(idempotency_key, external_reference)
        with self._lock:
            self.reconcile_calls += 1
            if self._reconcile_outcomes:
                return self._reconcile_outcomes.pop(0)
            state = self._provider_ledger.get(idempotency_key)
        if state == "SUCCEEDED":
            return ReconciliationOutcome.SUCCEEDED
        if state == "FAILED":
            return ReconciliationOutcome.FAILED
        return ReconciliationOutcome.ABSENT

    def verify(self, command: VerificationCommand) -> VerificationResult:
        with self._lock:
            self.verify_calls += 1
        if not self.capabilities.supports_outcome_verification:
            return VerificationResult(outcome=VerificationOutcome.UNAVAILABLE)
        if self._verify_resolver is not None:
            return self._verify_resolver(command)
        return VerificationResult(
            outcome=VerificationOutcome.VERIFIED,
            checked_fields=tuple(sorted(command.expected_state.keys())),
        )


def assert_recovery_invariants(
    session: Session,
    *,
    action_id: UUID,
    max_total_attempts: int | None = None,
    expected_key: str | None = None,
) -> Execution:
    """Assert core Week 4–5 relational, sequencing, uniqueness, and audit invariants."""
    executions = list(
        session.execute(select(Execution).where(Execution.action_id == action_id)).scalars().all()
    )
    assert len(executions) == 1, (
        f"Expected 1 Execution for action {action_id}, got {len(executions)}"
    )
    execution = executions[0]
    assert execution.idempotency_key
    if expected_key is not None:
        assert execution.idempotency_key == expected_key

    attempts = list(
        session.execute(
            select(ExecutionAttempt)
            .where(ExecutionAttempt.execution_id == execution.id)
            .order_by(ExecutionAttempt.attempt_number.asc(), ExecutionAttempt.id.asc())
        )
        .scalars()
        .all()
    )
    numbers = [a.attempt_number for a in attempts]
    assert numbers == list(range(1, len(attempts) + 1)), f"Non-sequential attempts: {numbers}"
    if max_total_attempts is not None:
        assert len(attempts) <= max_total_attempts

    decisions = list(
        session.execute(
            select(RecoveryDecision).where(RecoveryDecision.execution_id == execution.id)
        )
        .scalars()
        .all()
    )
    active = [
        d
        for d in decisions
        if d.status in (RecoveryDecisionStatus.PENDING.value, RecoveryDecisionStatus.APPROVED.value)
    ]
    assert len(active) <= 1, f"Multiple active RecoveryDecisions: {[d.id for d in active]}"

    audits = list(
        session.execute(select(AuditEvent).where(AuditEvent.execution_id == execution.id))
        .scalars()
        .all()
    )
    for ev in audits:
        data = ev.event_data if isinstance(ev.event_data, dict) else {}
        assert execution.idempotency_key not in str(data)
        if ev.event_type.startswith("recovery."):
            assert "claim_token" not in data

    return execution
