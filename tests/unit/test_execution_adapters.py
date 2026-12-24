"""Unit tests for Step 4B execution adapter contract, capabilities, registry, and outcomes."""

from __future__ import annotations

from uuid import uuid4

import pytest

from app.core.enums import ActionState, ExecutionAttemptStatus, ExecutionState
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterRegistry,
    AdapterResult,
    ExecutionCommand,
    MockExecutionAdapter,
    ReconciliationOutcome,
)
from app.modules.execution.outcomes import map_adapter_result, unknown_result_for_exception


def _make_command(
    *, action_type: str = "inventory.read", idem_key: str = "ag_exec_abc"
) -> ExecutionCommand:
    return ExecutionCommand(
        execution_id=uuid4(),
        attempt_id=uuid4(),
        attempt_number=1,
        action_id=uuid4(),
        agent_id=uuid4(),
        agent_environment="development",
        action_type=action_type,
        payload={"secret_payload": "MUST_NOT_APPEAR"},
        context={"ticket_id": "T-1"},
        idempotency_key=idem_key,
        correlation_id="corr_test_123",
        timeout_seconds=10.0,
    )


def test_adapter_capabilities_defaults_and_invariants() -> None:
    caps = AdapterCapabilities()
    assert caps.supports_outcome_lookup is False
    assert caps.supports_authoritative_absence is False
    assert caps.supports_retry_after_absent is False
    assert caps.supports_retry_after_failed is False
    assert caps.supports_outcome_verification is False
    assert not hasattr(caps, "supports_idempotent_retry")

    with pytest.raises(ValueError, match="supports_outcome_lookup"):
        AdapterCapabilities(supports_authoritative_absence=True)

    with pytest.raises(ValueError, match="supports_authoritative_absence"):
        AdapterCapabilities(
            supports_outcome_lookup=True,
            supports_retry_after_absent=True,
        )

    valid = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
        supports_outcome_verification=False,
    )
    assert valid.supports_retry_after_absent is True
    assert valid.supports_retry_after_failed is True


def test_execution_command_repr_redacts_secrets_and_idempotency_key() -> None:
    cmd = _make_command(idem_key="ag_exec_internal_secret_999")
    rendered = repr(cmd)
    assert "ag_exec_internal_secret_999" not in rendered
    assert "MUST_NOT_APPEAR" not in rendered
    assert "[REDACTED]" in rendered


def test_mock_adapter_determinism_deduplication_and_reconcile() -> None:
    adapter = MockExecutionAdapter()
    assert adapter.supports("inventory.read") is True
    assert adapter.supports("payment.refund") is True
    assert adapter.supports("payment.payout") is True
    assert adapter.supports("unknown.action") is False

    cmd = _make_command(action_type="payment.refund", idem_key="ag_exec_dedup_1")
    assert adapter.reconcile(idempotency_key=cmd.idempotency_key) is ReconciliationOutcome.ABSENT

    first = adapter.execute(cmd)
    second = adapter.execute(cmd)
    assert first == second
    assert first.outcome is AdapterOutcome.SUCCEEDED
    assert adapter.invocation_count == 1
    assert cmd.idempotency_key not in repr(first)
    assert adapter.reconcile(idempotency_key=cmd.idempotency_key) is ReconciliationOutcome.SUCCEEDED


def test_adapter_registry_fails_closed_for_unregistered_action() -> None:
    registry = AdapterRegistry(adapters=(MockExecutionAdapter(),))
    assert registry.get("inventory.read") is not None
    assert registry.get("crm.delete_customer") is None


@pytest.mark.parametrize(
    ("outcome", "retryable", "exp_attempt", "exp_exec", "exp_action", "exp_event", "exp_set_done"),
    [
        (
            AdapterOutcome.SUCCEEDED,
            False,
            ExecutionAttemptStatus.SUCCEEDED,
            ExecutionState.SUCCEEDED,
            ActionState.COMPLETED,
            "execution.succeeded",
            True,
        ),
        (
            AdapterOutcome.FAILED,
            True,
            ExecutionAttemptStatus.FAILED,
            ExecutionState.FAILED,
            ActionState.FAILED,
            "execution.failed",
            True,
        ),
        (
            AdapterOutcome.TIMEOUT,
            True,
            ExecutionAttemptStatus.TIMEOUT,
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            "execution.outcome_unknown",
            False,
        ),
        (
            AdapterOutcome.UNKNOWN,
            True,
            ExecutionAttemptStatus.UNKNOWN,
            ExecutionState.UNKNOWN,
            ActionState.EXECUTING,
            "execution.outcome_unknown",
            False,
        ),
    ],
)
def test_outcome_mapping_rules(
    outcome: AdapterOutcome,
    retryable: bool,
    exp_attempt: ExecutionAttemptStatus,
    exp_exec: ExecutionState,
    exp_action: ActionState,
    exp_event: str,
    exp_set_done: bool,
) -> None:
    result = AdapterResult(outcome=outcome, retryable=retryable)
    mapped = map_adapter_result(result)
    assert mapped.attempt_status is exp_attempt
    assert mapped.execution_status is exp_exec
    assert mapped.action_status is exp_action
    assert mapped.audit_event_type == exp_event
    assert mapped.set_execution_completed_at is exp_set_done


def test_malformed_result_and_unexpected_exception_map_to_unknown() -> None:
    mapped_bad = map_adapter_result("not-an-adapter-result")  # type: ignore[arg-type]
    assert mapped_bad.attempt_status is ExecutionAttemptStatus.UNKNOWN
    assert mapped_bad.execution_status is ExecutionState.UNKNOWN
    assert mapped_bad.action_status is ActionState.EXECUTING
    assert mapped_bad.set_execution_completed_at is False

    err_result = unknown_result_for_exception(RuntimeError("SENSITIVE_INTERNAL_DETAIL"))
    assert err_result.outcome is AdapterOutcome.UNKNOWN
    assert err_result.error_type == "RuntimeError"
    assert "SENSITIVE_INTERNAL_DETAIL" not in (err_result.error_message or "")
