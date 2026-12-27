"""Deterministic unit & opt-in live tests for StripeRefundTestAdapter (Week 7 Step 7D)."""

from __future__ import annotations

import json
import os
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from app.modules.execution.adapters.base import (
    AdapterOutcome,
    ExecutionCommand,
    ReconciliationOutcome,
    VerificationCommand,
    VerificationOutcome,
    VerificationReasonCode,
)
from app.modules.execution.adapters.registry import build_adapter_env, build_adapter_registry
from app.modules.execution.adapters.stripe_refund import (
    STRIPE_ADAPTER_NAME,
    StripeRefundTestAdapter,
    validate_stripe_test_api_key,
)

# Synthetic test-mode key constructed dynamically to avoid secret-scanner false positives.
_FAKE_TEST_KEY = "sk_" + "test_" + "51SyntheticTestKeyValue0123456789"
_FAKE_LIVE_KEY = "sk_" + "live_" + "51SyntheticLiveKeyValue0123456789"


def _cmd(payload: dict | None = None, *, idempotency_key: str | None = None) -> ExecutionCommand:
    return ExecutionCommand(
        execution_id=uuid4(),
        attempt_id=uuid4(),
        attempt_number=1,
        action_id=uuid4(),
        agent_id=uuid4(),
        agent_environment="development",
        action_type="payment.refund",
        payload=(
            payload
            if payload is not None
            else {
                "payment_intent_id": "pi_3TestIntent12345",
                "amount": 1500,
                "currency": "USD",
                "reason": "requested_by_customer",
                "order_id": "ord-1001",
            }
        ),
        context={},
        idempotency_key=idempotency_key or f"ag_exec_{uuid4().hex}",
        correlation_id="corr_stripe_unit",
        timeout_seconds=5.0,
    )


def _mock_adapter(handler) -> StripeRefundTestAdapter:
    return StripeRefundTestAdapter(
        api_key=_FAKE_TEST_KEY,
        api_base_url="https://api.stripe.test",
        transport=httpx.MockTransport(handler),
    )


def test_conservative_capabilities_and_secret_redaction() -> None:
    adapter = _mock_adapter(lambda _req: httpx.Response(500))
    assert adapter.name == STRIPE_ADAPTER_NAME
    assert adapter.supports("payment.refund") is True
    assert adapter.supports("payment.payout") is False
    assert adapter.capabilities.supports_outcome_lookup is True
    assert adapter.capabilities.supports_authoritative_absence is False
    assert adapter.capabilities.supports_retry_after_absent is False
    assert adapter.capabilities.supports_retry_after_failed is False
    assert adapter.capabilities.supports_outcome_verification is True
    assert _FAKE_TEST_KEY not in repr(adapter)


def test_rejects_live_mode_and_missing_credentials() -> None:
    with pytest.raises(ValueError, match="Live-mode"):
        validate_stripe_test_api_key(_FAKE_LIVE_KEY)
    with pytest.raises(ValueError, match="Live-mode"):
        validate_stripe_test_api_key("rk_" + "live_" + "51SyntheticLiveRestricted")
    with pytest.raises(ValueError, match="sk_test_"):
        validate_stripe_test_api_key("not_a_stripe_key_123456789")
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
            api_key_pepper=SecretStr("p" * 40),
            stripe_refund_adapter_enabled=True,
            stripe_test_api_key=None,
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
            api_key_pepper=SecretStr("p" * 40),
            stripe_refund_adapter_enabled=False,
            stripe_test_api_key=SecretStr(_FAKE_LIVE_KEY),
        )


def test_registry_no_silent_fallback_and_scoped_adapter_env() -> None:
    settings = Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        stripe_refund_adapter_enabled=True,
        stripe_test_api_key=SecretStr(_FAKE_TEST_KEY),
    )
    reg = build_adapter_registry(settings)
    refund_adapter = reg.get("payment.refund")
    assert refund_adapter is not None
    assert refund_adapter.name == STRIPE_ADAPTER_NAME
    other_adapter = reg.get("inventory.read")
    assert other_adapter is not None
    assert other_adapter.name == "mock-adapter"

    assert build_adapter_env("mock-adapter", settings) is None
    stripe_env = build_adapter_env(STRIPE_ADAPTER_NAME, settings)
    assert stripe_env is not None
    assert stripe_env["STRIPE_TEST_API_KEY"] == _FAKE_TEST_KEY


def test_execute_success_partial_charge_and_stable_idempotency_key() -> None:
    captured_headers: list[str] = []
    captured_bodies: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        raw_body = request.content.decode("utf-8")
        captured_headers.append(request.headers["Idempotency-Key"])
        captured_bodies.append(raw_body)
        parsed = parse_qs(raw_body)
        refund_json: dict[str, object] = {
            "id": "re_3TestRefund12345",
            "status": "succeeded",
            "amount": int(parsed["amount"][0]),
            "currency": "usd",
            "metadata": {"agentguard_order_id": "ord-1001"},
        }
        if "payment_intent" in parsed:
            refund_json["payment_intent"] = parsed["payment_intent"][0]
        if "charge" in parsed:
            refund_json["charge"] = parsed["charge"][0]
        return httpx.Response(200, json=refund_json)

    adapter = _mock_adapter(handler)
    cmd1 = _cmd(idempotency_key="ag_exec_stable_key_111111111111")
    res1 = adapter.execute(cmd1)
    assert res1.outcome is AdapterOutcome.SUCCEEDED
    assert res1.external_reference == "re_3TestRefund12345"

    # Re-executing with same logical execution key reuses exact same Idempotency-Key.
    cmd1_retry = _cmd(
        payload={"charge_id": "ch_3TestCharge99999", "amount": 500},
        idempotency_key="ag_exec_stable_key_111111111111",
    )
    res_retry = adapter.execute(cmd1_retry)
    assert res_retry.outcome is AdapterOutcome.SUCCEEDED

    # Different execution uses a different key.
    cmd2 = _cmd(idempotency_key="ag_exec_other_key_222222222222")
    adapter.execute(cmd2)

    assert captured_headers == [
        "ag_exec_stable_key_111111111111",
        "ag_exec_stable_key_111111111111",
        "ag_exec_other_key_222222222222",
    ]
    assert "payment_intent=pi_3TestIntent12345" in captured_bodies[0]
    assert "amount=1500" in captured_bodies[0]
    assert "charge=ch_3TestCharge99999" in captured_bodies[1]
    assert "amount=500" in captured_bodies[1]


@pytest.mark.parametrize(
    "bad_payload",
    [
        {},  # missing target
        {"payment_intent_id": "pi_12345678"},  # missing amount (must not trigger full refund)
        {"payment_intent_id": "pi_12345678", "amount": None},  # explicit null amount
        {"payment_intent_id": "pi_12345678", "charge_id": "ch_12345678"},  # both targets
        {"payment_intent_id": "bad_id"},
        {"payment_intent_id": "pi_12345678", "amount": 0},
        {"payment_intent_id": "pi_12345678", "amount": -50},
        {"payment_intent_id": "pi_12345678", "amount": 12.5},
        {"payment_intent_id": "pi_12345678", "amount": True},
        {"payment_intent_id": "pi_12345678", "amount": 99_999_999},  # exceeds max_amount
        {"payment_intent_id": "pi_12345678", "currency": "US"},
        {"payment_intent_id": "pi_12345678", "idempotency_key": "caller_override"},
        {"payment_intent_id": "pi_12345678", "api_key": _FAKE_TEST_KEY},
        {"payment_intent_id": "pi_12345678", "url": "https://evil.example.com"},
    ],
)
def test_invalid_payloads_fail_before_network_call(bad_payload: dict) -> None:
    called = [False]

    def handler(_req: httpx.Request) -> httpx.Response:
        called[0] = True
        return httpx.Response(200)

    adapter = _mock_adapter(handler)
    res = adapter.execute(_cmd(payload=bad_payload))
    assert res.outcome is AdapterOutcome.FAILED
    assert called[0] is False


def test_outcome_mapping_for_rejections_rate_limits_5xx_timeouts_and_malformed() -> None:
    # 402 definitive Stripe rejection -> FAILED.
    r402 = _mock_adapter(
        lambda _r: httpx.Response(402, json={"error": {"type": "card_error"}})
    ).execute(_cmd())
    assert r402.outcome is AdapterOutcome.FAILED

    # 400 non-Stripe JSON body -> UNKNOWN (fail safe).
    r400_bad = _mock_adapter(lambda _r: httpx.Response(400, text="proxy error")).execute(_cmd())
    assert r400_bad.outcome is AdapterOutcome.UNKNOWN

    # 429 rate limit -> UNKNOWN.
    r429 = _mock_adapter(
        lambda _r: httpx.Response(429, json={"error": {"type": "rate_limit_error"}})
    ).execute(_cmd())
    assert r429.outcome is AdapterOutcome.UNKNOWN

    # 503 server error -> UNKNOWN.
    r503 = _mock_adapter(lambda _r: httpx.Response(503, text="unavailable")).execute(_cmd())
    assert r503.outcome is AdapterOutcome.UNKNOWN

    # Timeout -> TIMEOUT.
    def raise_timeout(_r: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out")

    rt = _mock_adapter(raise_timeout).execute(_cmd())
    assert rt.outcome is AdapterOutcome.TIMEOUT

    # Connection drop -> UNKNOWN.
    def raise_conn(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("reset")

    rc = _mock_adapter(raise_conn).execute(_cmd())
    assert rc.outcome is AdapterOutcome.UNKNOWN

    # Malformed 200 JSON -> UNKNOWN.
    rm = _mock_adapter(lambda _r: httpx.Response(200, json={"id": "bad"})).execute(_cmd())
    assert rm.outcome is AdapterOutcome.UNKNOWN


def test_reconcile_never_claims_absent_without_evidence() -> None:
    adapter = _mock_adapter(lambda _r: httpx.Response(404))
    # Unknown refund ID -> INDETERMINATE (never ABSENT).
    assert adapter.reconcile(idempotency_key="ag_exec_x", external_reference=None) is (
        ReconciliationOutcome.INDETERMINATE
    )
    # 404 even with ID -> INDETERMINATE (conservative fail-closed).
    assert (
        adapter.reconcile(
            idempotency_key="ag_exec_x",
            external_reference="re_3MissingRefund123",
        )
        is ReconciliationOutcome.INDETERMINATE
    )

    # Known refund states map accurately.
    for status, expected in (
        ("succeeded", ReconciliationOutcome.SUCCEEDED),
        ("pending", ReconciliationOutcome.INDETERMINATE),
        ("failed", ReconciliationOutcome.FAILED),
        ("canceled", ReconciliationOutcome.FAILED),
    ):
        a = _mock_adapter(
            lambda _r, st=status: httpx.Response(
                200,
                json={"id": "re_3KnownRefund123", "status": st},
            )
        )
        assert a.reconcile(idempotency_key="k", external_reference="re_3KnownRefund123") is expected


def test_verify_handles_verified_pending_discrepancy_not_found_and_unavailable() -> None:
    def make_vcmd(ext_ref: str | None = "re_3VerifyRefund123") -> VerificationCommand:
        return VerificationCommand(
            execution_id=uuid4(),
            action_id=uuid4(),
            action_type="payment.refund",
            agent_environment="development",
            external_reference=ext_ref,
            expected_state={
                "order_id": "ord-1001",
                "amount": "1500",
                "currency": "USD",
                "expected_status": "refunded",
                "external_reference": "re_3VerifyRefund123",
            },
            idempotency_key="ag_exec_verify",
            correlation_id="corr_verify",
            timeout_seconds=5.0,
        )

    # Verified match.
    a_ok = _mock_adapter(
        lambda _r: httpx.Response(
            200,
            json={
                "id": "re_3VerifyRefund123",
                "status": "succeeded",
                "amount": 1500,
                "currency": "usd",
                "metadata": {"agentguard_order_id": "ord-1001"},
            },
        )
    )
    assert a_ok.verify(make_vcmd()).outcome is VerificationOutcome.VERIFIED

    # Pending stays INDETERMINATE.
    a_pend = _mock_adapter(
        lambda _r: httpx.Response(200, json={"id": "re_3VerifyRefund123", "status": "pending"})
    )
    assert a_pend.verify(make_vcmd()).outcome is VerificationOutcome.INDETERMINATE

    # Amount & currency mismatch -> DISCREPANCY.
    a_bad = _mock_adapter(
        lambda _r: httpx.Response(
            200,
            json={
                "id": "re_3VerifyRefund123",
                "status": "succeeded",
                "amount": 999,
                "currency": "eur",
                "metadata": {"agentguard_order_id": "ord-1001"},
            },
        )
    )
    v_bad = a_bad.verify(make_vcmd())
    assert v_bad.outcome is VerificationOutcome.DISCREPANCY
    codes = {d.reason_code for d in v_bad.discrepancies}
    assert VerificationReasonCode.AMOUNT_MISMATCH in codes
    assert VerificationReasonCode.CURRENCY_MISMATCH in codes

    # 404 -> DISCREPANCY (RECORD_NOT_FOUND).
    a_404 = _mock_adapter(lambda _r: httpx.Response(404, text=json.dumps({"error": {}})))
    v_404 = a_404.verify(make_vcmd())
    assert v_404.outcome is VerificationOutcome.DISCREPANCY
    assert v_404.discrepancies[0].reason_code is VerificationReasonCode.RECORD_NOT_FOUND

    # Missing ID -> INDETERMINATE.
    assert a_ok.verify(make_vcmd(ext_ref=None)).outcome is VerificationOutcome.INDETERMINATE

    # 503 -> UNAVAILABLE.
    a_503 = _mock_adapter(lambda _r: httpx.Response(503))
    assert a_503.verify(make_vcmd()).outcome is VerificationOutcome.UNAVAILABLE


@pytest.mark.skipif(
    os.environ.get("AGENTGUARD_RUN_LIVE_STRIPE_TESTS") != "1"
    or not os.environ.get("STRIPE_TEST_API_KEY"),
    reason="Opt-in live Stripe Test Mode test (set AGENTGUARD_RUN_LIVE_STRIPE_TESTS=1).",
)
def test_live_stripe_test_mode_lookup_only() -> None:
    """Opt-in read-only connectivity check using a strictly test-mode key."""
    key = validate_stripe_test_api_key(os.environ["STRIPE_TEST_API_KEY"])
    adapter = StripeRefundTestAdapter(api_key=key)
    outcome = adapter.reconcile(
        idempotency_key="ag_live_smoke",
        external_reference="re_nonexistent_smoke_000",
    )
    assert outcome is ReconciliationOutcome.INDETERMINATE


def test_execute_pending_returns_unknown_with_external_reference() -> None:
    """M-05: pending Stripe refunds MUST NOT be classified as SUCCEEDED/COMPLETED."""
    adapter = _mock_adapter(
        lambda _r: httpx.Response(
            200,
            json={
                "id": "re_3PendingRefund123",
                "status": "pending",
                "amount": 1500,
                "currency": "usd",
                "metadata": {"agentguard_order_id": "ord-1001"},
            },
        )
    )
    res = adapter.execute(_cmd())
    assert res.outcome is AdapterOutcome.UNKNOWN
    assert res.external_reference == "re_3PendingRefund123"
    assert res.error_type == "StripeRefundPending"
    assert res.response_metadata["stripe_status"] == "pending"
    assert res.result_summary["stripe_status"] == "pending"
