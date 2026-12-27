"""Unit tests for Step 4C expected-state builder, result validation, and verification service."""

from __future__ import annotations

from datetime import UTC, timedelta
from decimal import Decimal
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionState,
)
from app.core.exceptions import ConflictError
from app.db.base import utc_now
from app.db.models import ActionRequest, Agent, AuditEvent, Execution
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    MockExecutionAdapter,
    VerificationDiscrepancy,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
)
from app.modules.execution.expected_state import ExpectedStateStatus, build_expected_state
from app.modules.execution.verification import (
    OutcomeVerificationService,
    validate_verification_result,
)


def _settings(**overrides) -> Settings:
    defaults = {
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "verification_timeout_seconds": 10.0,
        "verification_lease_grace_seconds": 30.0,
        "verification_backoff_seconds": 30.0,
        "verification_max_attempts": 2,
    }
    defaults.update(overrides)
    return Settings(_env_file=None, **defaults)


def _make_pair(
    *,
    action_type: str = "payment.refund",
    payload: dict | None = None,
    action_status: ActionState = ActionState.COMPLETED,
    exec_status: ExecutionState = ExecutionState.SUCCEEDED,
    verified_at=None,
    external_reference: str | None = "ext_ref_1",
) -> tuple[ActionRequest, Execution]:
    now = utc_now()
    agent = Agent(
        id=uuid4(),
        name="ver-agent",
        environment=AgentEnvironment.PRODUCTION.value,
        status=AgentStatus.ACTIVE.value,
    )
    action = ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type=action_type,
        name="Refund",
        requested_payload=(
            payload
            if payload is not None
            else {"order_id": "ord-1", "amount": 50, "currency": "USD"}
        ),
        context={},
        idempotency_key="caller-key",
        status=action_status.value,
        policy_snapshot={},
        correlation_id=f"corr-{uuid4().hex[:10]}",
        created_at=now - timedelta(minutes=10),
        updated_at=now - timedelta(minutes=10),
    )
    action.agent = agent
    execution = Execution(
        id=uuid4(),
        action_id=action.id,
        status=exec_status.value,
        idempotency_key="ag_exec_internal_secret_key",
        external_reference=external_reference,
        started_at=now - timedelta(minutes=5),
        completed_at=now - timedelta(minutes=4),
        verified_at=verified_at,
        result={"status": "completed"},
        error={},
        created_at=now - timedelta(minutes=5),
        updated_at=now - timedelta(minutes=4),
    )
    return action, execution


def _verify_caps() -> AdapterCapabilities:
    return AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_outcome_verification=True,
    )


def _make_service(
    *,
    action: ActionRequest,
    execution: Execution,
    adapter: MockExecutionAdapter,
    settings: Settings | None = None,
) -> tuple[OutcomeVerificationService, MagicMock, MagicMock, MagicMock]:
    session = MagicMock()
    repo = MagicMock()
    audit_repo = MagicMock()
    repo.get_execution_action_id.return_value = action.id
    repo.lock_action_by_id_for_update.return_value = action
    repo.lock_execution_for_update.return_value = execution
    repo.get_latest_audit_event_by_type.return_value = None
    repo.count_audit_events_by_type.return_value = 0
    repo.get_terminal_event_for_claim.return_value = None

    def _capture_audit(_sess, **kwargs):
        ev = AuditEvent(id=uuid4(), created_at=utc_now(), **kwargs)
        if kwargs.get("event_type") == "execution.verification_attempted":
            repo.get_latest_audit_event_by_type.return_value = ev
        return ev

    audit_repo.append.side_effect = _capture_audit
    svc = OutcomeVerificationService(
        execution_repo=repo,
        audit_repo=audit_repo,
        adapter_registry=AdapterRegistry(adapters=(adapter,)),
        settings=settings or _settings(),
    )
    return svc, session, repo, audit_repo


def test_expected_state_builder_contracts() -> None:
    refund = build_expected_state(
        action_type="payment.refund",
        requested_payload={"order_id": "ord-1", "amount": Decimal("100.50"), "currency": "USD"},
        external_reference="ref_1",
    )
    assert refund.status is ExpectedStateStatus.READY
    assert refund.expected_state == {
        "order_id": "ord-1",
        "amount": "100.5",
        "expected_status": "refunded",
        "currency": "USD",
        "external_reference": "ref_1",
    }

    payout = build_expected_state(
        action_type="payment.payout",
        requested_payload={"amount": 250},
    )
    assert payout.status is ExpectedStateStatus.READY
    assert payout.expected_state == {"amount": "250", "expected_status": "settled"}

    assert (
        build_expected_state(action_type="inventory.read", requested_payload={}).status
        is ExpectedStateStatus.NOT_APPLICABLE
    )
    assert (
        build_expected_state(action_type="crm.update", requested_payload={}).status
        is ExpectedStateStatus.UNSUPPORTED
    )
    incomplete = build_expected_state(
        action_type="payment.refund",
        requested_payload={"order_id": "   ", "amount": True, "currency": "us"},
    )
    assert incomplete.status is ExpectedStateStatus.INCOMPLETE
    assert incomplete.missing_or_invalid_fields == ("amount", "currency", "order_id")

    normalized_currency = build_expected_state(
        action_type="payment.refund",
        requested_payload={"order_id": "ord-1", "amount": 500, "currency": " usd "},
    )
    assert normalized_currency.status is ExpectedStateStatus.READY
    assert normalized_currency.expected_state["currency"] == "USD"


def test_validate_verification_result_strict_allowlist_and_duplicates() -> None:
    allowed = frozenset({"order_id", "amount", "expected_status"})

    # Valid DISCREPANCY discards safe_summary.
    out, checked, disc, err = validate_verification_result(
        VerificationResult(
            outcome=VerificationOutcome.DISCREPANCY,
            checked_fields=("amount", "order_id"),
            discrepancies=(
                VerificationDiscrepancy(
                    field_name="amount",
                    reason_code=VerificationReasonCode.AMOUNT_MISMATCH,
                    safe_summary="SECRET_SHOULD_BE_DISCARDED",
                ),
            ),
        ),
        allowed_fields=allowed,
    )
    assert out is VerificationOutcome.DISCREPANCY
    assert checked == ("amount", "order_id")
    assert len(disc) == 1 and "SECRET_SHOULD_BE_DISCARDED" not in disc[0].model_dump_json()
    assert err is None

    # Duplicate checked_fields -> INDETERMINATE.
    assert (
        validate_verification_result(
            VerificationResult(
                outcome=VerificationOutcome.VERIFIED,
                checked_fields=("amount", "amount"),
            ),
            allowed_fields=allowed,
        )[0]
        is VerificationOutcome.INDETERMINATE
    )

    # Unknown field in checked_fields -> INDETERMINATE.
    assert (
        validate_verification_result(
            VerificationResult(
                outcome=VerificationOutcome.VERIFIED,
                checked_fields=("evil_field",),
            ),
            allowed_fields=allowed,
        )[0]
        is VerificationOutcome.INDETERMINATE
    )

    # Unknown reason code string -> INDETERMINATE.
    assert (
        validate_verification_result(
            VerificationResult(
                outcome=VerificationOutcome.DISCREPANCY,
                checked_fields=("amount",),
                discrepancies=(
                    VerificationDiscrepancy(
                        field_name="amount",
                        reason_code="ARBITRARY_TEXT",  # type: ignore[arg-type]
                    ),
                ),
            ),
            allowed_fields=allowed,
        )[0]
        is VerificationOutcome.INDETERMINATE
    )

    # VERIFIED with non-empty discrepancies -> INDETERMINATE.
    assert (
        validate_verification_result(
            VerificationResult(
                outcome=VerificationOutcome.VERIFIED,
                checked_fields=("amount",),
                discrepancies=(
                    VerificationDiscrepancy(
                        field_name="amount",
                        reason_code=VerificationReasonCode.AMOUNT_MISMATCH,
                    ),
                ),
            ),
            allowed_fields=allowed,
        )[0]
        is VerificationOutcome.INDETERMINATE
    )


def test_verified_sets_verified_at_without_changing_completed_at() -> None:
    action, execution = _make_pair()
    orig_completed = execution.completed_at
    adapter = MockExecutionAdapter(capabilities=_verify_caps())
    svc, session, _repo, audit_repo = _make_service(
        action=action, execution=execution, adapter=adapter
    )

    resp = svc.verify_execution(session, execution_id=execution.id)

    assert resp.outcome is VerificationOutcome.VERIFIED
    assert resp.execution_status is ExecutionState.SUCCEEDED
    assert resp.action_status is ActionState.COMPLETED
    assert execution.completed_at == orig_completed
    assert execution.verified_at is not None and execution.verified_at.tzinfo == UTC
    assert "ag_exec_internal_secret_key" not in str(audit_repo.append.call_args_list)


def test_discrepancy_escalates_action_and_keeps_execution_succeeded() -> None:
    action, execution = _make_pair()
    orig_completed = execution.completed_at
    adapter = MockExecutionAdapter(
        capabilities=_verify_caps(),
        verification_resolver=lambda _cmd: VerificationResult(
            outcome=VerificationOutcome.DISCREPANCY,
            checked_fields=("amount", "expected_status"),
            discrepancies=(
                VerificationDiscrepancy(
                    field_name="amount",
                    reason_code=VerificationReasonCode.AMOUNT_MISMATCH,
                    safe_summary="DO_NOT_LEAK_SUMMARY",
                ),
            ),
        ),
    )
    svc, _session, _repo, audit_repo = _make_service(
        action=action, execution=execution, adapter=adapter
    )

    resp = svc.verify_execution(_session, execution_id=execution.id)

    assert resp.outcome is VerificationOutcome.DISCREPANCY
    assert execution.status == ExecutionState.SUCCEEDED.value
    assert execution.completed_at == orig_completed
    assert execution.verified_at is None
    assert action.status == ActionState.ESCALATED.value
    assert "DO_NOT_LEAK_SUMMARY" not in resp.model_dump_json()
    assert "DO_NOT_LEAK_SUMMARY" not in str(audit_repo.append.call_args_list)
    assert (
        audit_repo.append.call_args_list[-1].kwargs["event_type"]
        == "execution.verification_discrepancy"
    )


def test_incomplete_expected_state_skips_adapter_no_claim_and_escalates() -> None:
    action, execution = _make_pair(payload={"order_id": "  "})
    adapter = MockExecutionAdapter(capabilities=_verify_caps())
    svc, session, _repo, audit_repo = _make_service(
        action=action, execution=execution, adapter=adapter
    )

    resp = svc.verify_execution(session, execution_id=execution.id)

    assert resp.outcome is VerificationOutcome.INDETERMINATE
    assert resp.action_status is ActionState.ESCALATED
    assert execution.status == ExecutionState.SUCCEEDED.value
    assert execution.verified_at is None
    assert adapter.verify_count == 0
    assert audit_repo.append.call_count == 1
    assert (
        audit_repo.append.call_args.kwargs["event_type"] == "execution.verification_indeterminate"
    )
    assert (
        audit_repo.append.call_args.kwargs["event_data"]["reason_code"]
        == "INCOMPLETE_EXPECTED_STATE"
    )

    # Repeating immediately fails fast with 409 without appending duplicate events.
    with pytest.raises(ConflictError) as exc_info:
        svc.verify_execution(session, execution_id=execution.id)
    assert exc_info.value.code == "EXECUTION_NOT_VERIFIABLE"
    assert audit_repo.append.call_count == 1


def test_active_claim_and_indeterminate_backoff_and_max_attempts() -> None:
    action, execution = _make_pair()
    adapter = MockExecutionAdapter(capabilities=_verify_caps())
    svc, session, repo, audit_repo = _make_service(
        action=action, execution=execution, adapter=adapter
    )
    now = utc_now()

    # Active lease rejects with 409 VERIFICATION_ALREADY_IN_PROGRESS.
    repo.get_latest_audit_event_by_type.return_value = AuditEvent(
        id=uuid4(),
        event_type="execution.verification_attempted",
        event_data={
            "claim_token": "tok_active",
            "lease_expires_at": (now + timedelta(seconds=30)).isoformat(),
        },
        created_at=now,
    )
    repo.get_terminal_event_for_claim.return_value = None
    with pytest.raises(ConflictError) as exc_active:
        svc.verify_execution(session, execution_id=execution.id)
    assert exc_active.value.code == "VERIFICATION_ALREADY_IN_PROGRESS"

    # Active backoff rejects with 409 VERIFICATION_BACKOFF_ACTIVE.
    repo.get_terminal_event_for_claim.return_value = AuditEvent(
        id=uuid4(),
        event_type="execution.verification_indeterminate",
        event_data={
            "claim_token": "tok_active",
            "next_retry_at": (now + timedelta(seconds=25)).isoformat(),
        },
        created_at=now,
    )
    with pytest.raises(ConflictError) as exc_backoff:
        svc.verify_execution(session, execution_id=execution.id)
    assert exc_backoff.value.code == "VERIFICATION_BACKOFF_ACTIVE"

    # Max attempts exhausted escalates ActionRequest.
    repo.get_terminal_event_for_claim.return_value = AuditEvent(
        id=uuid4(),
        event_type="execution.verification_indeterminate",
        event_data={
            "claim_token": "tok_active",
            "next_retry_at": (now - timedelta(seconds=1)).isoformat(),
        },
        created_at=now - timedelta(minutes=2),
    )
    repo.count_audit_events_by_type.return_value = 2
    resp = svc.verify_execution(session, execution_id=execution.id)
    assert resp.action_status is ActionState.ESCALATED
    assert adapter.verify_count == 0
    assert (
        audit_repo.append.call_args_list[-1].kwargs["event_type"]
        == "execution.verification_exhausted"
    )


def test_stale_claim_token_rejected_in_phase3() -> None:
    action, execution = _make_pair()
    adapter = MockExecutionAdapter(capabilities=_verify_caps())
    svc, session, repo, _audit_repo = _make_service(
        action=action, execution=execution, adapter=adapter
    )

    def _steal_claim(cmd):
        repo.get_latest_audit_event_by_type.return_value = AuditEvent(
            id=uuid4(),
            event_type="execution.verification_attempted",
            event_data={"claim_token": "newer_worker_token"},
            created_at=utc_now(),
        )
        return VerificationResult(
            outcome=VerificationOutcome.VERIFIED,
            checked_fields=tuple(sorted(cmd.expected_state.keys())),
        )

    adapter._verification_resolver = _steal_claim
    with pytest.raises(ConflictError) as exc_info:
        svc.verify_execution(session, execution_id=execution.id)
    assert exc_info.value.code == "STALE_VERIFICATION_CLAIM"
    assert execution.verified_at is None
    session.rollback.assert_called_once()
