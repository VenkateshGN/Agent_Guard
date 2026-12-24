"""Unit tests for Week 6 Step 6C Dashboard Backend helpers and service logic."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionState,
    RecoveryAction,
)
from app.core.exceptions import RequestValidationError, ResourceNotFoundError
from app.modules.dashboard.filters import (
    MAX_REASON_LENGTH,
    REDACTED_PLACEHOLDER,
    sanitize_audit_event_data,
    sanitize_reason_text,
    sanitize_safe_ref,
    sanitize_search_term,
    validate_date_range,
)
from app.modules.dashboard.service import (
    DashboardService,
    _policy_summary,
    _suggest_next_step,
    _verification_status,
)
from app.modules.diagnosis.schemas import (
    DiagnosisResult,
    FailureCategory,
    FailureCertainty,
    FailureSeverity,
)


def _make_diagnosis(
    *,
    category: FailureCategory,
    certainty: FailureCertainty,
) -> DiagnosisResult:
    return DiagnosisResult(
        execution_id=uuid4(),
        action_id=uuid4(),
        category=category,
        severity=FailureSeverity.HIGH,
        certainty=certainty,
        may_have_executed=certainty != FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
        summary="Test diagnosis summary.",
        evidence=[],
        latest_attempt_number=1,
        diagnosed_at=datetime.now(UTC),
    )


def test_validate_date_range_normalizes_and_rejects_inverted() -> None:
    assert validate_date_range(None, None) == (None, None)

    naive_start = datetime(2026, 1, 1, 10, 0, 0)
    offset_end = datetime(2026, 1, 1, 18, 0, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    start, end = validate_date_range(naive_start, offset_end)
    assert start == datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)
    assert end == datetime(2026, 1, 1, 12, 30, 0, tzinfo=UTC)

    # Inverted range rejected with INVALID_DATE_RANGE.
    with pytest.raises(RequestValidationError) as exc_info:
        validate_date_range(
            datetime(2026, 1, 2, 0, 0, 0, tzinfo=UTC),
            datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC),
        )
    assert exc_info.value.code == "INVALID_DATE_RANGE"


def test_sanitize_search_term_trims_escapes_and_bounds() -> None:
    assert sanitize_search_term(None) is None
    assert sanitize_search_term("   ") is None
    assert sanitize_search_term(r"  foo_bar%baz\qux  ") == r"foo\_bar\%baz\\qux"

    with pytest.raises(RequestValidationError):
        sanitize_search_term("a" * 129)


def test_sanitize_safe_ref_filters_unsafe_values() -> None:
    assert sanitize_safe_ref("ext-ref_123:abc/def.1") == "ext-ref_123:abc/def.1"
    assert sanitize_safe_ref("bad ref with spaces") is None
    assert sanitize_safe_ref("bad\nref") is None
    assert sanitize_safe_ref("a" * 129) is None
    assert sanitize_safe_ref(123) is None


def test_sanitize_audit_event_data_enforces_strict_allowlist() -> None:
    raw = {
        "action_id": str(uuid4()),
        "outcome": "DISCREPANCY",
        "risk_score": 45,
        "external_reference": "pay_ref_999",
        "checked_fields": ["amount", "currency", "bad field\n", "ok_field-1"],
        "reason_codes": ["AMOUNT_MISMATCH", "bad\ntoken"],
        "discrepancies": [
            {"field_name": "amount", "reason_code": "MISMATCH", "actual": 999, "expected": 100},
            {"field_name": "incomplete"},
        ],
        # Disallowed sensitive / internal keys MUST be dropped.
        "claim_token": "tok_secret_12345",
        "idempotency_key": "idem_secret_12345",
        "api_key": "ag_dev_secret",
        "authorization": "Bearer secret",
        "safe_summary": "potentially sensitive text",
        "raw_body": {"card": "4242"},
        "error_message": "Traceback with internal host details",
        "long_value": "x" * 200,
    }
    clean = sanitize_audit_event_data(raw)

    assert clean["outcome"] == "DISCREPANCY"
    assert clean["risk_score"] == 45
    assert clean["external_reference"] == "pay_ref_999"
    assert clean["checked_fields"] == ["amount", "currency", "ok_field-1"]
    assert clean["reason_codes"] == ["AMOUNT_MISMATCH"]
    assert clean["discrepancies"] == [{"field_name": "amount", "reason_code": "MISMATCH"}]

    for forbidden in (
        "claim_token",
        "idempotency_key",
        "api_key",
        "authorization",
        "safe_summary",
        "raw_body",
        "error_message",
        "long_value",
    ):
        assert forbidden not in clean

    assert sanitize_audit_event_data("not-a-dict") == {}
    assert sanitize_audit_event_data({"external_reference": "unsafe value"}) == {}


def test_suggest_next_step_mapping() -> None:
    assert (
        _suggest_next_step(
            _make_diagnosis(
                category=FailureCategory.VERIFICATION_DISCREPANCY,
                certainty=FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT,
            )
        )
        == RecoveryAction.ESCALATE.value
    )
    assert (
        _suggest_next_step(
            _make_diagnosis(
                category=FailureCategory.NETWORK_TIMEOUT,
                certainty=FailureCertainty.POTENTIALLY_EXECUTED,
            )
        )
        == RecoveryAction.RECONCILE.value
    )
    assert (
        _suggest_next_step(
            _make_diagnosis(
                category=FailureCategory.BUSINESS_REJECTION,
                certainty=FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
            )
        )
        == RecoveryAction.RETRY.value
    )
    assert (
        _suggest_next_step(
            _make_diagnosis(
                category=FailureCategory.UNKNOWN_FAILURE,
                certainty=FailureCertainty.INSUFFICIENT_EVIDENCE,
            )
        )
        == RecoveryAction.ESCALATE.value
    )


def test_policy_summary_omits_rules_and_handles_empty() -> None:
    assert _policy_summary(None) is None
    assert _policy_summary({}) is None
    assert _policy_summary("invalid") is None

    summary = _policy_summary(
        {
            "final_effect": "REQUIRE_APPROVAL",
            "reason_code": "AMOUNT_THRESHOLD",
            "winning_policy_version": 3,
            "evaluated_policy_count": 2,
            "rules": {"secret_rule": True},
        }
    )
    assert summary is not None
    assert summary.final_effect == "REQUIRE_APPROVAL"
    assert summary.reason_code == "AMOUNT_THRESHOLD"
    assert summary.winning_policy_version == 3
    assert summary.evaluated_policy_count == 2
    assert not hasattr(summary, "rules")

    # Booleans must not be coerced into int fields.
    bad_ints = _policy_summary({"winning_policy_version": True, "evaluated_policy_count": False})
    assert bad_ints is not None
    assert bad_ints.winning_policy_version is None
    assert bad_ints.evaluated_policy_count is None


def test_verification_status_precedence() -> None:
    now = datetime.now(UTC)
    ev_disc = SimpleNamespace(event_type="execution.verification_discrepancy")
    ev_ind = SimpleNamespace(event_type="execution.verification_indeterminate")

    assert _verification_status(ExecutionState.SUCCEEDED.value, now, [ev_disc]) == "VERIFIED"
    assert _verification_status(ExecutionState.SUCCEEDED.value, None, [ev_disc]) == "DISCREPANCY"
    assert _verification_status(ExecutionState.SUCCEEDED.value, None, [ev_ind]) == "INDETERMINATE"
    assert _verification_status(ExecutionState.SUCCEEDED.value, None, []) == "UNVERIFIED"
    assert _verification_status(ExecutionState.FAILED.value, None, []) == "NOT_APPLICABLE"


def test_service_not_found_and_empty_pagination() -> None:
    repo = MagicMock()
    repo.get_agent_with_stats.return_value = None
    repo.get_action_detail_bundle.return_value = None
    repo.get_execution_detail_bundle.return_value = None
    repo.get_recovery_decision_detail.return_value = None
    repo.list_agents.return_value = ([], 0)

    service = DashboardService(repository=repo, diagnosis_service=MagicMock())
    session = MagicMock()

    with pytest.raises(ResourceNotFoundError) as e_agent:
        service.get_agent_detail(session, agent_id=uuid4())
    assert e_agent.value.code == "AGENT_NOT_FOUND"

    with pytest.raises(ResourceNotFoundError) as e_action:
        service.get_action_detail(session, action_id=uuid4())
    assert e_action.value.code == "ACTION_NOT_FOUND"

    with pytest.raises(ResourceNotFoundError) as e_exec:
        service.get_execution_detail(session, execution_id=uuid4())
    assert e_exec.value.code == "EXECUTION_NOT_FOUND"

    with pytest.raises(ResourceNotFoundError) as e_dec:
        service.get_recovery_decision_detail(session, decision_id=uuid4())
    assert e_dec.value.code == "RECOVERY_DECISION_NOT_FOUND"

    page = service.list_agents(
        session,
        limit=10,
        offset=0,
        search="alpha",
        status=AgentStatus.ACTIVE,
        environment=AgentEnvironment.DEVELOPMENT,
    )
    assert page.items == []
    assert page.total == 0
    assert page.limit == 10
    assert page.offset == 0


def test_service_list_actions_maps_agent_name_and_filters() -> None:
    now = datetime.now(UTC)
    action = SimpleNamespace(
        id=uuid4(),
        agent_id=uuid4(),
        action_type="payment.refund",
        name="Refund #1",
        status=ActionState.AWAITING_APPROVAL.value,
        correlation_id="corr-123",
        created_at=now,
        updated_at=now,
    )
    repo = MagicMock()
    repo.list_actions.return_value = ([(action, "billing-agent")], 1)
    service = DashboardService(repository=repo, diagnosis_service=MagicMock())

    page = service.list_actions(
        MagicMock(),
        limit=20,
        offset=0,
        action_type="  payment.refund  ",
        correlation_id="  corr_123  ",
    )
    assert page.total == 1
    assert page.items[0].agent_name == "billing-agent"
    assert page.items[0].status is ActionState.AWAITING_APPROVAL
    call_kwargs = repo.list_actions.call_args.kwargs
    assert call_kwargs["action_type"] == "payment.refund"
    assert call_kwargs["correlation_id"] == r"corr\_123"


def test_sanitize_reason_text_redacts_secrets_and_preserves_explanations() -> None:
    benign = "Transient HTTP 503 failure; retry eligible after 30s backoff."
    assert sanitize_reason_text(benign) == benign
    assert sanitize_reason_text(None) == ""
    assert sanitize_reason_text("   ") == ""

    # Construct synthetic credentials dynamically so secret scanners never trigger.
    fake_ag_key = "ag_" + "dev_" + "123456789." + ("A" * 24)
    fake_sk = "sk_" + "live_" + "SyntheticSecretValue987654"
    fake_ghp = "ghp_" + ("x" * 24)
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_exec_idem = "ag_" + "exec_" + ("a1b2c3d4" * 4)
    fake_bearer = "Bearer " + "SyntheticJwtTokenValue123456"
    fake_claim = "claim_tok_secret_777"
    fake_password = "SuperSecretPassword99!"

    dirty = (
        f"Provider failed after {fake_ag_key}, {fake_sk}, {fake_ghp}, {fake_aws}, "
        f"exec={fake_exec_idem}, {fake_bearer}, claim_token={fake_claim}, "
        f"password={fake_password}, api_key='inline_secret_abc', "
        f"idempotency_key=caller_idem_999.\x00\x07 Retry recommended."
    )
    cleaned = sanitize_reason_text(dirty)

    assert "Provider failed after" in cleaned
    assert "Retry recommended." in cleaned
    assert REDACTED_PLACEHOLDER in cleaned
    assert "\x00" not in cleaned
    assert "\x07" not in cleaned

    for secret in (
        fake_ag_key,
        fake_sk,
        fake_ghp,
        fake_aws,
        fake_exec_idem,
        "SyntheticJwtTokenValue123456",
        fake_claim,
        fake_password,
        "inline_secret_abc",
        "caller_idem_999",
    ):
        assert secret not in cleaned, f"Secret leaked in sanitized reason: {secret}"

    # Length cap enforced cleanly.
    truncated = sanitize_reason_text("r" * (MAX_REASON_LENGTH + 50))
    assert len(truncated) == MAX_REASON_LENGTH
    assert truncated.endswith("…")
