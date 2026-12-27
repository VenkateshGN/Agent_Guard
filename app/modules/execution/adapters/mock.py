"""Deterministic in-memory mock execution adapter (zero external network calls)."""

from __future__ import annotations

from collections.abc import Callable
from threading import Lock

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

DEFAULT_MOCK_ACTION_TYPES = frozenset({"inventory.read", "payment.refund", "payment.payout"})


class MockExecutionAdapter:
    """Thread-safe deterministic mock adapter modeling idempotent downstream behavior."""

    name = "mock-adapter"
    # In-memory test double holds parent-process state (invocation counts & ledger).
    # Real external adapters omit this flag and are isolated in a subprocess by default.
    is_in_process_mock = True
    default_capabilities = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
        supports_outcome_verification=False,
    )

    def __init__(
        self,
        *,
        supported_action_types: frozenset[str] = DEFAULT_MOCK_ACTION_TYPES,
        outcome_resolver: Callable[[ExecutionCommand], AdapterResult] | None = None,
        reconcile_resolver: Callable[[str, str | None], ReconciliationOutcome] | None = None,
        verification_resolver: Callable[[VerificationCommand], VerificationResult] | None = None,
        capabilities: AdapterCapabilities | None = None,
    ) -> None:
        self._supported = frozenset(supported_action_types)
        self._resolver = outcome_resolver
        self._reconcile_resolver = reconcile_resolver
        self._verification_resolver = verification_resolver
        self.capabilities = capabilities or self.default_capabilities
        self._lock = Lock()
        self._results_by_key: dict[str, AdapterResult] = {}
        self.invocation_count = 0
        self.reconcile_count = 0
        self.verify_count = 0

    def supports(self, action_type: str) -> bool:
        return action_type in self._supported

    def execute(self, command: ExecutionCommand) -> AdapterResult:
        """Execute deterministically and deduplicate repeated internal idempotency keys."""
        with self._lock:
            existing = self._results_by_key.get(command.idempotency_key)
            if existing is not None:
                return existing

            self.invocation_count += 1
            if self._resolver is not None:
                result = self._resolver(command)
            else:
                slug = command.action_type.replace(".", "_")
                ext_ref = f"mock_{slug}_{command.execution_id.hex[:12]}"
                result = AdapterResult(
                    outcome=AdapterOutcome.SUCCEEDED,
                    external_reference=ext_ref,
                    result_summary={
                        "adapter": self.name,
                        "action_type": command.action_type,
                        "status": "completed",
                    },
                    response_metadata={"adapter": self.name, "mock": True},
                )
            self._results_by_key[command.idempotency_key] = result
            return result

    def reconcile(
        self,
        *,
        idempotency_key: str,
        external_reference: str | None = None,
        timeout_seconds: float | None = None,  # noqa: ARG002 — in-memory deterministic lookup
    ) -> ReconciliationOutcome:
        """Deterministic reconciliation lookup backed by the in-memory idempotency ledger."""
        with self._lock:
            self.reconcile_count += 1
            if self._reconcile_resolver is not None:
                return self._reconcile_resolver(idempotency_key, external_reference)
            result = self._results_by_key.get(idempotency_key)
        if result is None:
            return ReconciliationOutcome.ABSENT
        if result.outcome is AdapterOutcome.SUCCEEDED:
            return ReconciliationOutcome.SUCCEEDED
        if result.outcome is AdapterOutcome.FAILED:
            return ReconciliationOutcome.FAILED
        return ReconciliationOutcome.INDETERMINATE

    def verify(self, command: VerificationCommand) -> VerificationResult:
        """Deterministic verification hook (returns UNAVAILABLE unless opted in)."""
        with self._lock:
            self.verify_count += 1
            if not self.capabilities.supports_outcome_verification:
                return VerificationResult(outcome=VerificationOutcome.UNAVAILABLE)
            if self._verification_resolver is not None:
                return self._verification_resolver(command)
        return VerificationResult(
            outcome=VerificationOutcome.VERIFIED,
            checked_fields=tuple(sorted(command.expected_state.keys())),
        )

    def reset(self) -> None:
        """Clear recorded mock state (for test isolation)."""
        with self._lock:
            self._results_by_key.clear()
            self.invocation_count = 0
            self.reconcile_count = 0
            self.verify_count = 0
