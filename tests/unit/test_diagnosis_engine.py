"""Unit tests for Week 5 Step 5C Failure Diagnosis Engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.core.enums import (
    ActionState,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.modules.diagnosis import (
    FailureCategory,
    FailureCauseAnalyzer,
    FailureCertainty,
    FailureClassifier,
    FailureDiagnosisService,
    FailureEvidenceCollector,
    FailureSeverity,
)


def _now() -> datetime:
    return datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)


def _make_records(
    *,
    action_status: ActionState = ActionState.FAILED,
    exec_status: ExecutionState = ExecutionState.FAILED,
    exec_ext_ref: str | None = None,
    exec_verified_at: datetime | None = None,
    exec_error: dict | None = None,
    exec_idempotency_key: str = "ag_exec_internal_secret_key_999",
    action_idempotency_key: str = "caller_secret_idem_123",
    requested_payload: dict | None = None,
    attempts: list[ExecutionAttempt] | None = None,
    audit_events: list[AuditEvent] | None = None,
) -> tuple[ActionRequest, Execution, list[ExecutionAttempt], list[AuditEvent]]:
    ts = _now()
    action_id = uuid4()
    exec_id = uuid4()
    action = ActionRequest(
        id=action_id,
        agent_id=uuid4(),
        action_type="payment.refund",
        name="Refund test",
        requested_payload=requested_payload
        if requested_payload is not None
        else {"order_id": "ord_123", "amount": 50, "secret_note": "DO_NOT_LEAK_PAYLOAD"},
        context={"caller_ip": "10.0.0.1", "secret_ctx": "DO_NOT_LEAK_CTX"},
        idempotency_key=action_idempotency_key,
        status=action_status.value,
        correlation_id="corr_diag_unit",
        created_at=ts,
        updated_at=ts,
    )
    execution = Execution(
        id=exec_id,
        action_id=action_id,
        status=exec_status.value,
        idempotency_key=exec_idempotency_key,
        external_reference=exec_ext_ref,
        started_at=ts,
        completed_at=(
            ts + timedelta(seconds=1)
            if exec_status in (ExecutionState.SUCCEEDED, ExecutionState.FAILED)
            else None
        ),
        verified_at=exec_verified_at,
        result={},
        error=exec_error if exec_error is not None else {},
        created_at=ts,
        updated_at=ts,
    )
    if attempts is None:
        attempts = []
    else:
        for att in attempts:
            att.execution_id = exec_id
    if audit_events is None:
        audit_events = []
    else:
        for ev in audit_events:
            ev.execution_id = exec_id
            ev.action_id = action_id
            ev.agent_id = action.agent_id
    return action, execution, attempts, audit_events


def _make_attempt(
    *,
    attempt_number: int = 1,
    status: ExecutionAttemptStatus = ExecutionAttemptStatus.FAILED,
    error_type: str | None = None,
    error_message: str | None = None,
    response_metadata: dict | None = None,
    external_reference: str | None = None,
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
) -> ExecutionAttempt:
    ts = started_at or _now()
    return ExecutionAttempt(
        id=uuid4(),
        execution_id=uuid4(),
        attempt_number=attempt_number,
        status=status.value,
        started_at=ts,
        completed_at=(
            completed_at
            if completed_at is not None
            else (
                ts + timedelta(seconds=1) if status is not ExecutionAttemptStatus.STARTED else None
            )
        ),
        request_metadata={"authorization": "Bearer SECRET_REQ_TOKEN"},
        response_metadata=response_metadata if response_metadata is not None else {},
        error_type=error_type,
        error_message=error_message,
        external_reference=external_reference,
        created_at=ts,
    )


def _make_audit(
    event_type: str,
    *,
    event_data: dict | None = None,
    created_at: datetime | None = None,
) -> AuditEvent:
    return AuditEvent(
        id=uuid4(),
        event_type=event_type,
        actor_type=AuditActorType.SYSTEM.value,
        actor_id="system",
        description=f"event {event_type}",
        event_data=event_data if event_data is not None else {},
        correlation_id="corr_diag_unit",
        created_at=created_at or _now(),
    )


def _diagnose(
    action: ActionRequest,
    execution: Execution,
    attempts: list[ExecutionAttempt],
    audit_events: list[AuditEvent],
    *,
    now: datetime | None = None,
    stale_after_seconds: float | None = 60.0,
):
    collector = FailureEvidenceCollector()
    classifier = FailureClassifier()
    analyzer = FailureCauseAnalyzer()
    evidence = collector.collect(
        action=action,
        execution=execution,
        attempts=attempts,
        audit_events=audit_events,
        now=now or _now() + timedelta(seconds=2),
        stale_after_seconds=stale_after_seconds,
    )
    classification = classifier.classify(evidence)
    analysis = analyzer.analyze(evidence, classification)
    return evidence, classification, analysis


@pytest.mark.parametrize(
    ("error_type", "expected_category", "expected_severity"),
    [
        ("AUTHENTICATION_ERROR", FailureCategory.AUTHENTICATION_FAILURE, FailureSeverity.HIGH),
        ("AUTHORIZATION_ERROR", FailureCategory.AUTHORIZATION_FAILURE, FailureSeverity.HIGH),
        ("VALIDATION_ERROR", FailureCategory.VALIDATION_FAILURE, FailureSeverity.LOW),
        ("RATE_LIMITED", FailureCategory.RATE_LIMITED, FailureSeverity.LOW),
        (
            "SERVICE_UNAVAILABLE_PRE_EXECUTION",
            FailureCategory.PROVIDER_UNAVAILABLE,
            FailureSeverity.MEDIUM,
        ),
        ("BUSINESS_REJECTION", FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
        ("INSUFFICIENT_FUNDS", FailureCategory.BUSINESS_REJECTION, FailureSeverity.MEDIUM),
    ],
)
def test_confirmed_no_side_effect_allowlisted_categories(
    error_type: str,
    expected_category: FailureCategory,
    expected_severity: FailureSeverity,
) -> None:
    att = _make_attempt(status=ExecutionAttemptStatus.FAILED, error_type=error_type)
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att],
        audit_events=[_make_audit("execution.started"), _make_audit("execution.failed")],
    )
    _, classification, analysis = _diagnose(action, execution, attempts, audits)
    assert classification.category is expected_category
    assert classification.severity is expected_severity
    assert classification.certainty is FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
    assert classification.may_have_executed is False
    assert analysis.latest_attempt_number == 1


def test_network_timeout_never_confirmed_no_side_effect() -> None:
    att = _make_attempt(
        status=ExecutionAttemptStatus.TIMEOUT,
        error_type="TimeoutError",
        error_message="Stripe refund timed out after 30s — definitely failed!",
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.EXECUTING,
        exec_status=ExecutionState.UNKNOWN,
        attempts=[att],
        audit_events=[_make_audit("execution.started"), _make_audit("execution.outcome_unknown")],
    )
    _, classification, analysis = _diagnose(action, execution, attempts, audits)
    assert classification.category is FailureCategory.NETWORK_TIMEOUT
    assert classification.severity is FailureSeverity.HIGH
    assert classification.certainty is FailureCertainty.POTENTIALLY_EXECUTED
    assert classification.certainty is not FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
    assert classification.may_have_executed is True
    assert "may have executed" in analysis.summary
    assert "definitely failed" not in analysis.summary


def test_connection_failure_is_potentially_executed() -> None:
    att = _make_attempt(
        status=ExecutionAttemptStatus.UNKNOWN,
        error_type="ConnectionResetError",
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.EXECUTING,
        exec_status=ExecutionState.UNKNOWN,
        attempts=[att],
    )
    _, classification, _ = _diagnose(action, execution, attempts, audits)
    assert classification.category is FailureCategory.CONNECTION_FAILURE
    assert classification.certainty is FailureCertainty.POTENTIALLY_EXECUTED
    assert classification.may_have_executed is True


def test_unknown_and_unexpected_exception_and_malformed_response() -> None:
    for error_type in (None, "RuntimeError", "MalformedAdapterResult"):
        att = _make_attempt(
            status=ExecutionAttemptStatus.UNKNOWN,
            error_type=error_type,
            error_message="secret exception trace sk_live_abc",
        )
        action, execution, attempts, audits = _make_records(
            action_status=ActionState.EXECUTING,
            exec_status=ExecutionState.UNKNOWN,
            attempts=[att],
        )
        _, classification, analysis = _diagnose(action, execution, attempts, audits)
        assert classification.category is FailureCategory.UNKNOWN_FAILURE
        assert classification.certainty is FailureCertainty.POTENTIALLY_EXECUTED
        assert classification.may_have_executed is True
        assert "secret exception trace" not in analysis.summary


def test_ambiguous_5xx_never_becomes_confirmed_no_side_effect() -> None:
    att_by_status = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type="VALIDATION_ERROR",
        response_metadata={"http_status": 503},
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att_by_status],
    )
    _, cls_1, _ = _diagnose(action, execution, attempts, audits)
    assert cls_1.category is FailureCategory.PROVIDER_UNAVAILABLE
    assert cls_1.certainty is FailureCertainty.POTENTIALLY_EXECUTED
    assert cls_1.may_have_executed is True

    att_by_token = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type="HTTP_503",
    )
    action2, execution2, attempts2, audits2 = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att_by_token],
    )
    _, cls_2, _ = _diagnose(action2, execution2, attempts2, audits2)
    assert cls_2.category is FailureCategory.PROVIDER_UNAVAILABLE
    assert cls_2.certainty is FailureCertainty.POTENTIALLY_EXECUTED


def test_verification_discrepancy_classified_confirmed_executed_inconsistent() -> None:
    att = _make_attempt(
        status=ExecutionAttemptStatus.SUCCEEDED,
        external_reference="ref_pay_123",
    )
    disc_audit = _make_audit(
        "execution.verification_discrepancy",
        event_data={
            "claim_token": "SECRET_CLAIM_TOKEN",
            "discrepancies": [
                {
                    "field_name": "amount",
                    "reason_code": "AMOUNT_MISMATCH",
                    "safe_summary": "SECRET_RAW_DIFF_99",
                }
            ],
            "checked_fields": ["amount", "order_id"],
        },
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.ESCALATED,
        exec_status=ExecutionState.SUCCEEDED,
        exec_ext_ref="ref_pay_123",
        attempts=[att],
        audit_events=[_make_audit("execution.succeeded"), disc_audit],
    )
    evidence, classification, analysis = _diagnose(action, execution, attempts, audits)
    assert classification.category is FailureCategory.VERIFICATION_DISCREPANCY
    assert classification.severity is FailureSeverity.CRITICAL
    assert classification.certainty is FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT
    assert classification.may_have_executed is True
    assert "amount" in analysis.summary
    serialized = analysis.model_dump_json() + evidence.model_dump_json()
    assert "SECRET_CLAIM_TOKEN" not in serialized
    assert "SECRET_RAW_DIFF_99" not in serialized


def test_missing_evidence_fails_closed() -> None:
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.EXECUTING,
        exec_status=ExecutionState.UNKNOWN,
        attempts=[],
    )
    _, classification, _ = _diagnose(action, execution, attempts, audits)
    assert classification.category is FailureCategory.UNKNOWN_FAILURE
    assert classification.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE
    assert classification.may_have_executed is True


def test_missing_or_arbitrary_error_type_cannot_prove_zero_side_effect() -> None:
    # Missing structured error_type despite FAILED statuses and reassuring message.
    att_missing = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type=None,
        error_message="Provider guarantees nothing happened, safe to retry!",
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        exec_error={"error_type": "VALIDATION_ERROR"},  # must NOT mask missing attempt error_type
        attempts=[att_missing],
    )
    _, cls_missing, analysis_missing = _diagnose(action, execution, attempts, audits)
    assert cls_missing.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE
    assert cls_missing.may_have_executed is True
    assert "Provider guarantees" not in analysis_missing.summary

    # Unrecognized clean error_type token.
    att_unknown = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type="VALIDATION_ERROR_MAYBE_COMMITTED",
    )
    action2, execution2, attempts2, audits2 = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att_unknown],
    )
    _, cls_unknown, _ = _diagnose(action2, execution2, attempts2, audits2)
    assert cls_unknown.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE
    assert cls_unknown.may_have_executed is True

    # Invalid/arbitrary error_type string with spaces/secrets.
    att_invalid = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type="invalid bearer secret_token_xyz",
    )
    action3, execution3, attempts3, audits3 = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att_invalid],
    )
    ev3, cls_invalid, analysis3 = _diagnose(action3, execution3, attempts3, audits3)
    assert ev3.error_type is None
    assert ev3.has_unrecognized_error_type_format is True
    assert cls_invalid.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE
    assert "secret_token_xyz" not in analysis3.summary


def test_stale_started_attempt_never_confirmed_no_side_effect() -> None:
    started_old = _now() - timedelta(seconds=120)
    att = _make_attempt(
        status=ExecutionAttemptStatus.STARTED,
        started_at=started_old,
        completed_at=None,
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.EXECUTING,
        exec_status=ExecutionState.EXECUTING,
        attempts=[att],
    )
    ev, classification, _ = _diagnose(
        action,
        execution,
        attempts,
        audits,
        now=_now(),
        stale_after_seconds=60.0,
    )
    assert ev.is_stale_started is True
    assert classification.category is FailureCategory.NETWORK_TIMEOUT
    assert classification.certainty is FailureCertainty.POTENTIALLY_EXECUTED
    assert classification.may_have_executed is True


def test_multiple_attempts_latest_selected_and_prior_failed_cannot_override_unknown() -> None:
    att1 = _make_attempt(
        attempt_number=1,
        status=ExecutionAttemptStatus.FAILED,
        error_type="VALIDATION_ERROR",
        started_at=_now() - timedelta(seconds=10),
    )
    att2 = _make_attempt(
        attempt_number=2,
        status=ExecutionAttemptStatus.UNKNOWN,
        error_type="TimeoutError",
        started_at=_now() - timedelta(seconds=2),
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.EXECUTING,
        exec_status=ExecutionState.UNKNOWN,
        attempts=[att2, att1],  # intentionally out of order to test deterministic sorting
    )
    ev, classification, analysis = _diagnose(action, execution, attempts, audits)
    assert ev.latest_attempt_number == 2
    assert analysis.latest_attempt_number == 2
    assert classification.category is FailureCategory.NETWORK_TIMEOUT
    assert classification.certainty is FailureCertainty.POTENTIALLY_EXECUTED
    assert classification.may_have_executed is True


def test_contradictory_evidence_blocks_confirmed_no_side_effect() -> None:
    # Contradiction 1: succeeded audit event alongside FAILED attempt/execution.
    att = _make_attempt(status=ExecutionAttemptStatus.FAILED, error_type="BUSINESS_REJECTION")
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att],
        audit_events=[_make_audit("execution.succeeded")],
    )
    _, cls_1, _ = _diagnose(action, execution, attempts, audits)
    assert cls_1.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE
    assert cls_1.may_have_executed is True

    # Contradiction 2: external reference recorded alongside FAILED.
    att2 = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type="VALIDATION_ERROR",
        external_reference="ch_ext_123",
    )
    action2, execution2, attempts2, audits2 = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att2],
    )
    _, cls_2, _ = _diagnose(action2, execution2, attempts2, audits2)
    assert cls_2.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE

    # Contradiction 3: prior ambiguous TIMEOUT attempt unresolved before FAILED attempt 2.
    prior_timeout = _make_attempt(
        attempt_number=1,
        status=ExecutionAttemptStatus.TIMEOUT,
        error_type="TimeoutError",
        started_at=_now() - timedelta(seconds=10),
    )
    second_fail = _make_attempt(
        attempt_number=2,
        status=ExecutionAttemptStatus.FAILED,
        error_type="VALIDATION_ERROR",
        started_at=_now() - timedelta(seconds=2),
    )
    action3, execution3, attempts3, audits3 = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[prior_timeout, second_fail],
    )
    _, cls_3, _ = _diagnose(action3, execution3, attempts3, audits3)
    assert cls_3.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE

    # Contradiction 4: verification discrepancy present alongside FAILED status.
    att4 = _make_attempt(status=ExecutionAttemptStatus.FAILED, error_type="VALIDATION_ERROR")
    action4, execution4, attempts4, audits4 = _make_records(
        action_status=ActionState.ESCALATED,
        exec_status=ExecutionState.FAILED,
        attempts=[att4],
        audit_events=[_make_audit("execution.verification_discrepancy")],
    )
    _, cls_4, _ = _diagnose(action4, execution4, attempts4, audits4)
    assert cls_4.category is FailureCategory.VERIFICATION_DISCREPANCY
    assert cls_4.certainty is FailureCertainty.INSUFFICIENT_EVIDENCE
    assert cls_4.certainty is not FailureCertainty.CONFIRMED_NO_SIDE_EFFECT


def test_evidence_sanitization_strips_all_sensitive_fields() -> None:
    att = _make_attempt(
        status=ExecutionAttemptStatus.FAILED,
        error_type="BUSINESS_REJECTION",
        error_message="Bearer SUPER_SECRET_ERR password=123",
        response_metadata={
            "adapter": "mock-adapter",
            "api_key": "SECRET_RESP_KEY",
            "raw_body": "SECRET_RAW_BODY",
            "http_status": 422,
        },
        external_reference="ref?token=SECRET_REF_TOKEN",
    )
    audit = _make_audit(
        "execution.verification_attempted",
        event_data={
            "claim_token": "SECRET_CLAIM_123",
            "authorization": "Bearer SECRET_AUDIT_TOKEN",
        },
    )
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        exec_idempotency_key="ag_exec_SUPER_INTERNAL_IDEM",
        action_idempotency_key="caller_SUPER_IDEM",
        attempts=[att],
        audit_events=[audit],
    )
    evidence, _, analysis = _diagnose(action, execution, attempts, audits)
    blob = evidence.model_dump_json() + analysis.model_dump_json()
    for secret in (
        "DO_NOT_LEAK_PAYLOAD",
        "DO_NOT_LEAK_CTX",
        "SECRET_REQ_TOKEN",
        "SUPER_SECRET_ERR",
        "password=123",
        "SECRET_RESP_KEY",
        "SECRET_RAW_BODY",
        "SECRET_REF_TOKEN",
        "SECRET_CLAIM_123",
        "SECRET_AUDIT_TOKEN",
        "ag_exec_SUPER_INTERNAL_IDEM",
        "caller_SUPER_IDEM",
    ):
        assert secret not in blob
    assert evidence.external_reference is None
    assert evidence.has_external_reference is True
    assert evidence.http_status == 422


def test_diagnosis_service_is_read_only_and_idempotent() -> None:
    att = _make_attempt(status=ExecutionAttemptStatus.FAILED, error_type="RATE_LIMITED")
    action, execution, attempts, audits = _make_records(
        action_status=ActionState.FAILED,
        exec_status=ExecutionState.FAILED,
        attempts=[att],
    )
    agent = Agent(id=action.agent_id, name="a", environment="development", status="ACTIVE")
    mock_repo = MagicMock()
    mock_repo.get_execution_and_action_for_agent.return_value = (execution, action)
    mock_repo.list_attempts_for_execution.return_value = attempts
    mock_repo.list_audit_events_for_execution.return_value = audits
    mock_session = MagicMock()

    svc = FailureDiagnosisService(repository=mock_repo)
    r1 = svc.diagnose_for_agent(mock_session, agent=agent, execution_id=execution.id)
    r2 = svc.diagnose_for_agent(mock_session, agent=agent, execution_id=execution.id)

    assert r1.category == r2.category == FailureCategory.RATE_LIMITED
    assert r1.certainty == r2.certainty == FailureCertainty.CONFIRMED_NO_SIDE_EFFECT
    assert r1.evidence == r2.evidence
    assert r1.summary == r2.summary
    mock_session.add.assert_not_called()
    mock_session.flush.assert_not_called()
    mock_session.commit.assert_not_called()
    mock_session.delete.assert_not_called()
