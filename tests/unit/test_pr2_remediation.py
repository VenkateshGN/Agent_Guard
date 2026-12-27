"""Regression tests for PR #2 pre-merge remediation (H-01, H-02, M-01..M-03, M-08, M-09)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from pydantic import ValidationError
from starlette.requests import Request

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.logging import JsonLogFormatter
from app.core.rate_limit.dependencies import client_ip_identifier
from app.core.redaction import REDACTED, redact_string, redact_value
from app.modules.diagnosis.schemas import (
    DiagnosisResult,
    FailureCategory,
    FailureCertainty,
    FailureSeverity,
)
from app.modules.execution.adapters.base import (
    AdapterCapabilities,
    AdapterOutcome,
    ExecutionCommand,
)
from app.modules.execution.adapters.stripe_refund import StripeRefundTestAdapter
from app.modules.execution.reconciliation import ReconciliationOutcome, ReconciliationService
from app.modules.recovery.eligibility import evaluate_strategy_eligibility


def _base_settings(**overrides: Any) -> Settings:
    data: dict[str, Any] = {
        "app_env": "production",
        "database_url": "postgresql+psycopg://user:pass@localhost:5432/agentguard",
        "api_key_pepper": "p" * 40,
        "reviewer_auth_mode": "oidc",
        "oidc_issuer": "https://idp.example.com",
        "oidc_audience": "https://api.example.com",
        "oidc_jwks_url": "https://idp.example.com/.well-known/jwks.json",
        "rate_limit_enabled": True,
        "metrics_enabled": False,
        "worker_metrics_enabled": False,
        "otel_enabled": False,
        "otel_console_exporter": False,
    }
    data.update(overrides)
    return Settings(**data)


# ---------------------------------------------------------------------------
# H-01: Empty / whitespace OTLP endpoint normalization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("raw_endpoint", [None, "", "   ", "\t\n"])
def test_h01_empty_otlp_endpoint_coerces_to_none_in_production(
    raw_endpoint: str | None,
) -> None:
    cfg = _base_settings(otel_exporter_otlp_endpoint=raw_endpoint)
    assert cfg.otel_exporter_otlp_endpoint is None


def test_h01_valid_https_otlp_endpoint_accepted() -> None:
    cfg = _base_settings(
        otel_enabled=True,
        otel_exporter_otlp_endpoint="https://otel.example.com/v1/traces",
    )
    assert cfg.otel_exporter_otlp_endpoint == "https://otel.example.com/v1/traces"


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "ftp://otel.example.com/v1/traces",
        "http://otel.example.com/v1/traces",
        "https://169.254.169.254/v1/traces",
        "https://user:pass@otel.example.com/v1/traces",
    ],
)
def test_h01_invalid_non_empty_otlp_endpoint_fails_closed(bad_endpoint: str) -> None:
    with pytest.raises(ValidationError):
        _base_settings(otel_exporter_otlp_endpoint=bad_endpoint)


# ---------------------------------------------------------------------------
# H-02: Linked APPROVED RETRY finalization on authoritative ABSENT
# ---------------------------------------------------------------------------


def _run_finalize_linked_decision(
    *,
    outcome: ReconciliationOutcome,
    escalated: bool = False,
    initial_status: str = RecoveryDecisionStatus.APPROVED.value,
) -> tuple[Any, list[dict[str, Any]]]:
    now = datetime.now(UTC)
    exec_id = uuid4()
    action_id = uuid4()
    agent_id = uuid4()
    decision_id = uuid4()

    action = SimpleNamespace(id=action_id, agent_id=agent_id, correlation_id="corr_h02")
    execution = SimpleNamespace(id=exec_id, action_id=action_id)
    attempt = SimpleNamespace(
        id=uuid4(),
        attempt_number=2,
        request_metadata={"recovery_decision_id": str(decision_id)},
    )
    decision = SimpleNamespace(
        id=decision_id,
        execution_id=exec_id,
        status=initial_status,
        recovery_action=RecoveryAction.RETRY.value,
        decided_by="reviewer-1",
        decided_at=now - timedelta(minutes=2),
        created_at=now - timedelta(minutes=3),
        updated_at=now - timedelta(minutes=2),
    )

    repo = MagicMock()
    repo.lock_attempts_for_update.return_value = [attempt]
    repo.lock_recovery_decision_for_update.return_value = decision

    appended: list[dict[str, Any]] = []
    audit_repo = MagicMock()
    audit_repo.append.side_effect = lambda session, **kwargs: appended.append(kwargs)

    svc = ReconciliationService(execution_repo=repo, audit_repo=audit_repo)
    svc._finalize_linked_retry_decision_locked(
        MagicMock(),
        action=action,
        execution=execution,
        done_at=now,
        outcome=outcome,
        escalated=escalated,
    )
    return decision, appended


def test_h02_absent_cancels_linked_approved_retry_decision() -> None:
    decision, events = _run_finalize_linked_decision(outcome=ReconciliationOutcome.ABSENT)
    assert decision.status == RecoveryDecisionStatus.CANCELLED.value
    assert len(events) == 1
    assert events[0]["event_type"] == "recovery.decision_cancelled"
    assert events[0]["event_data"]["previous_status"] == RecoveryDecisionStatus.APPROVED.value
    assert events[0]["event_data"]["new_status"] == RecoveryDecisionStatus.CANCELLED.value
    assert events[0]["event_data"]["reason_codes"] == ["RECONCILE_ABSENT"]
    assert events[0]["event_data"]["reconciliation_outcome"] == ReconciliationOutcome.ABSENT.value


def test_h02_indeterminate_keeps_linked_approved_retry_decision() -> None:
    decision, events = _run_finalize_linked_decision(outcome=ReconciliationOutcome.INDETERMINATE)
    assert decision.status == RecoveryDecisionStatus.APPROVED.value
    assert events == []


def test_h02_succeeded_marks_linked_decision_executed() -> None:
    decision, events = _run_finalize_linked_decision(outcome=ReconciliationOutcome.SUCCEEDED)
    assert decision.status == RecoveryDecisionStatus.EXECUTED.value
    assert events[0]["event_type"] == "recovery.decision_executed"


# ---------------------------------------------------------------------------
# M-01: Redaction blind spots (and non-secret preservation)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "secret"),
    [
        ('{"password": "SuperSecretValue123"}', "SuperSecretValue123"),
        ('{"api_key": "custom_raw_key_123456"}', "custom_raw_key_123456"),
        ('{"x-reviewer-key": "rev_secret_1234567890"}', "rev_secret_1234567890"),
        ("db_password=SuperSecretValue123", "SuperSecretValue123"),
        ("client_secret=MyClientSecretValue", "MyClientSecretValue"),
        ("postgres://admin:secretpass@db:5432/agentguard", "secretpass"),
        ('{"password":"NoSpaceSecret"}', "NoSpaceSecret"),
    ],
)
def test_m01_redact_string_catches_quoted_prefixed_and_postgres_secrets(
    raw: str,
    secret: str,
) -> None:
    out = redact_string(raw)
    assert secret not in out
    assert REDACTED in out


def test_m01_redact_string_preserves_harmless_fields() -> None:
    safe = 'span_id=abc123 order_id="ORD-1001" payment_intent_id="pi_123" "token_count": 5'
    assert redact_string(safe) == safe


# ---------------------------------------------------------------------------
# M-02: JsonLogFormatter redacts non-container objects in extra
# ---------------------------------------------------------------------------


class _LeakyObj:
    def __str__(self) -> str:
        return "client_secret=LeakyCustomObjectSecret"


def test_m02_json_log_formatter_redacts_non_container_extras() -> None:
    record = logging.LogRecord(
        name="agentguard.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="event",
        args=(),
        exc_info=None,
    )
    record.raw_bytes = b"postgres://admin:BytesPass@db:5432/app"
    record.raw_set = {"db_password=SetPass123"}
    record.raw_frozenset = frozenset({"api_key=FrozenPass123"})
    record.raw_exc = RuntimeError("Bearer super_secret_bearer_token")
    record.raw_obj = _LeakyObj()

    rendered = JsonLogFormatter().format(record)
    parsed = json.loads(rendered)
    assert parsed["message"] == "event"
    for leaked in (
        "BytesPass",
        "SetPass123",
        "FrozenPass123",
        "super_secret_bearer_token",
        "LeakyCustomObjectSecret",
    ):
        assert leaked not in rendered
    assert isinstance(redact_value(b"secret=abc"), str)
    assert REDACTED in redact_value(b"secret=abc")


# ---------------------------------------------------------------------------
# M-03: Client IP normalization & IPv4-mapped IPv6 trusted-proxy handling
# ---------------------------------------------------------------------------


def _make_request(client_host: str, xff: str | None = None) -> Request:
    headers = [(b"x-forwarded-for", xff.encode("latin-1"))] if xff is not None else []
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/actions",
        "headers": headers,
        "client": (client_host, 12345),
    }
    return Request(scope)


def test_m03_equivalent_ipv6_and_ipv4_mapped_share_rate_limit_bucket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _base_settings(trusted_proxy_cidrs=["172.18.0.0/16"])
    monkeypatch.setattr("app.core.rate_limit.dependencies.get_settings", lambda: cfg)

    id_a = client_ip_identifier(_make_request("2001:DB8::1"))
    id_b = client_ip_identifier(_make_request("2001:0db8:0:0:0:0:0:1"))
    assert id_a == id_b == "ip:2001:db8::1"

    mapped_peer_xff = client_ip_identifier(
        _make_request("::ffff:172.18.0.5", "::ffff:203.0.113.10")
    )
    plain_peer_xff = client_ip_identifier(_make_request("172.18.0.5", "203.0.113.10"))
    assert mapped_peer_xff == plain_peer_xff == "ip:203.0.113.10"

    untrusted_spoof = client_ip_identifier(_make_request("::ffff:198.51.100.7", "203.0.113.99"))
    assert untrusted_spoof == "ip:198.51.100.7"


# ---------------------------------------------------------------------------
# M-08: Stripe refund POST response consistency check
# ---------------------------------------------------------------------------


def _stripe_cmd(payload: dict[str, Any] | None = None) -> ExecutionCommand:
    return ExecutionCommand(
        action_id=uuid4(),
        execution_id=uuid4(),
        attempt_id=uuid4(),
        attempt_number=1,
        agent_id=uuid4(),
        agent_environment="development",
        action_type="payment.refund",
        payload=payload
        or {
            "order_id": "ORD-M08",
            "amount": 2500,
            "currency": "USD",
            "payment_intent_id": "pi_m08_123456",
        },
        context={},
        idempotency_key="ag_exec_0123456789abcdef0123456789abcdef",
        correlation_id="corr_m08",
        timeout_seconds=5.0,
    )


def _mock_stripe_adapter(refund_body: dict[str, Any]) -> StripeRefundTestAdapter:
    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/v1/refunds"
        return httpx.Response(200, json=refund_body)

    return StripeRefundTestAdapter(
        api_key="sk_test_synthetic_not_real_12345",
        api_base_url="https://api.stripe.com",
        transport=httpx.MockTransport(_handler),
    )


def test_m08_matching_stripe_response_succeeds() -> None:
    adapter = _mock_stripe_adapter(
        {
            "id": "re_m08_ok",
            "status": "succeeded",
            "amount": 2500,
            "currency": "usd",
            "payment_intent": "pi_m08_123456",
        }
    )
    result = adapter.execute(_stripe_cmd())
    assert result.outcome is AdapterOutcome.SUCCEEDED
    assert result.external_reference == "re_m08_ok"


@pytest.mark.parametrize(
    ("bad_field", "bad_value", "expected_mismatch"),
    [
        ("amount", 9999, "amount"),
        ("currency", "eur", "currency"),
        ("payment_intent", "pi_other_999999", "payment_intent_id"),
    ],
)
def test_m08_stripe_response_mismatch_returns_unknown_not_failed(
    bad_field: str,
    bad_value: Any,
    expected_mismatch: str,
) -> None:
    body: dict[str, Any] = {
        "id": "re_m08_mismatch",
        "status": "succeeded",
        "amount": 2500,
        "currency": "usd",
        "payment_intent": "pi_m08_123456",
    }
    body[bad_field] = bad_value
    result = _mock_stripe_adapter(body).execute(_stripe_cmd())
    assert result.outcome is AdapterOutcome.UNKNOWN
    assert result.external_reference == "re_m08_mismatch"
    assert result.error_type == "StripeResponseMismatch"
    assert expected_mismatch in result.response_metadata["mismatch_fields"]


def test_m08_stripe_charge_mismatch_returns_unknown() -> None:
    adapter = _mock_stripe_adapter(
        {
            "id": "re_m08_ch_mismatch",
            "status": "succeeded",
            "amount": 2500,
            "currency": "usd",
            "charge": "ch_wrong_999",
        }
    )
    cmd = _stripe_cmd(
        {
            "order_id": "ORD-M08-CH",
            "amount": 2500,
            "currency": "USD",
            "charge_id": "ch_expected_123",
        }
    )
    result = adapter.execute(cmd)
    assert result.outcome is AdapterOutcome.UNKNOWN
    assert result.response_metadata["mismatch_fields"] == ["charge_id"]


# ---------------------------------------------------------------------------
# M-09: Earlier unresolved ambiguous attempt blocks Path B (ABSENT) retry
# ---------------------------------------------------------------------------


def _eval_path_b_with_prior_status(
    *,
    prior_resolved_event: str | None,
) -> Any:
    now = datetime.now(UTC)
    exec_id = uuid4()
    action_id = uuid4()
    att1 = SimpleNamespace(
        id=uuid4(),
        attempt_number=1,
        status=ExecutionAttemptStatus.TIMEOUT.value,
        external_reference=None,
    )
    att2 = SimpleNamespace(
        id=uuid4(),
        attempt_number=2,
        status=ExecutionAttemptStatus.UNKNOWN.value,
        external_reference=None,
    )
    execution = SimpleNamespace(
        id=exec_id,
        action_id=action_id,
        status=ExecutionState.UNKNOWN.value,
        verified_at=None,
        external_reference=None,
    )
    events = [
        SimpleNamespace(
            id=uuid4(),
            event_type="execution.reconciliation_absent",
            event_data={"reconciled_attempt_id": str(att2.id)},
            created_at=now,
        )
    ]
    if prior_resolved_event is not None:
        events.append(
            SimpleNamespace(
                id=uuid4(),
                event_type=prior_resolved_event,
                event_data={"reconciled_attempt_id": str(att1.id)},
                created_at=now - timedelta(seconds=10),
            )
        )
    diagnosis = DiagnosisResult(
        execution_id=exec_id,
        action_id=action_id,
        execution_status=ExecutionState.UNKNOWN,
        action_status=ActionState.EXECUTING,
        category=FailureCategory.NETWORK_TIMEOUT,
        severity=FailureSeverity.HIGH,
        certainty=FailureCertainty.POTENTIALLY_EXECUTED,
        may_have_executed=True,
        recommended_action=RecoveryAction.RECONCILE,
        summary="attempt timed out",
        diagnosed_at=now,
    )
    caps = AdapterCapabilities(
        supports_outcome_lookup=True,
        supports_authoritative_absence=True,
        supports_retry_after_absent=True,
        supports_retry_after_failed=True,
    )
    return evaluate_strategy_eligibility(
        strategy=RecoveryAction.RETRY,
        execution=execution,
        attempts=[att1, att2],
        audit_events=events,
        diagnosis=diagnosis,
        capabilities=caps,
        max_retry_attempts=4,
    )


def test_m09_path_b_blocks_retry_with_prior_unresolved_ambiguous_attempt() -> None:
    res = _eval_path_b_with_prior_status(prior_resolved_event=None)
    assert res.eligible is False
    assert any(r.code == "RETRY_BLOCKED_BY_PRIOR_AMBIGUOUS_ATTEMPT" for r in res.reasons)


@pytest.mark.parametrize(
    "resolved_event",
    ["execution.reconciliation_absent", "execution.reconciled_failed"],
)
def test_m09_path_b_allows_retry_when_prior_attempt_authoritatively_resolved(
    resolved_event: str,
) -> None:
    res = _eval_path_b_with_prior_status(prior_resolved_event=resolved_event)
    assert res.eligible is True
    assert any(r.code == "RETRY_ELIGIBLE_AUTHORITATIVE_ABSENT" for r in res.reasons)
