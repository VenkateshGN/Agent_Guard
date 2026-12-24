"""Deterministic mock order-management demo showing Scenarios A–D via AgentGuard.

All business actions use server-side registered mock adapters (never local bypass calls).
No external payment provider or LLM API key is required.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    MockExecutionAdapter,
    ReconciliationOutcome,
)

DEMO_ACTION_TYPES = frozenset(
    {
        "inventory.check",
        "order.create",
        "order.cancel",
        "payment.refund",
    }
)


class MockOrderManagementAdapter(MockExecutionAdapter):
    """In-memory order-management ExecutionAdapter registered server-side in AgentGuard."""

    name = "mock-order-management"

    def __init__(
        self,
        *,
        lost_response_keys: set[str] | None = None,
    ) -> None:
        self._lost_response_keys = lost_response_keys if lost_response_keys is not None else set()
        self.side_effect_ledger: dict[str, dict[str, Any]] = {}
        self.side_effect_count = 0

        def _resolve(command) -> AdapterResult:
            if command.idempotency_key not in self.side_effect_ledger:
                self.side_effect_ledger[command.idempotency_key] = {
                    "action_type": command.action_type,
                    "status": "applied",
                }
                self.side_effect_count += 1
            if command.action_type in self._lost_response_keys or (
                command.idempotency_key in self._lost_response_keys
            ):
                return AdapterResult(
                    outcome=AdapterOutcome.TIMEOUT,
                    error_type="TimeoutError",
                    error_message="Provider accepted operation but response was lost.",
                )
            return AdapterResult(
                outcome=AdapterOutcome.SUCCEEDED,
                external_reference=f"ord_ref_{uuid4().hex[:10]}",
                result_summary={
                    "adapter": self.name,
                    "action_type": command.action_type,
                    "status": "completed",
                },
            )

        def _reconcile(idempotency_key: str, _external_ref: str | None) -> ReconciliationOutcome:
            if idempotency_key in self.side_effect_ledger:
                return ReconciliationOutcome.SUCCEEDED
            return ReconciliationOutcome.ABSENT

        super().__init__(
            supported_action_types=DEMO_ACTION_TYPES,
            outcome_resolver=_resolve,
            reconcile_resolver=_reconcile,
            capabilities=AdapterCapabilities(
                supports_outcome_lookup=True,
                supports_authoritative_absence=True,
                supports_retry_after_absent=True,
                supports_retry_after_failed=True,
                supports_outcome_verification=False,
            ),
        )


def build_demo_registry(adapter: MockOrderManagementAdapter) -> AdapterRegistry:
    """Register the mock order-management adapter in a server-side AdapterRegistry."""
    return AdapterRegistry(adapters=(adapter,))
