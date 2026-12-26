"""Unit tests for Task 1 (API/worker adapter registry consistency) & Task 2 (local provider)."""

from __future__ import annotations

import httpx
import pytest
from pydantic import SecretStr

from app.core.config import get_settings
from app.modules.execution import router as exec_router
from app.modules.execution.adapters.mock import MockExecutionAdapter
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.execution.adapters.stripe_refund import (
    STRIPE_ADAPTER_NAME,
    StripeRefundTestAdapter,
)
from app.modules.recovery import router as recovery_router
from examples.local_stripe_provider import LocalStripeProvider

_SYNTHETIC_STRIPE_TEST_KEY = "sk_" + "test_" + "51Step8CDemoKeyNotReal12345"
_SYNTHETIC_STRIPE_LIVE_KEY = "sk_" + "live_" + "51Step8CDemoKeyNotReal12345"


def test_build_adapter_registry_stripe_enabled_vs_disabled() -> None:
    base = get_settings()

    disabled_settings = base.model_copy(
        update={"stripe_refund_adapter_enabled": False, "stripe_test_api_key": None}
    )
    disabled_reg = build_adapter_registry(disabled_settings)
    refund_disabled = disabled_reg.get("payment.refund")
    assert isinstance(refund_disabled, MockExecutionAdapter)
    assert disabled_reg.get_by_name(STRIPE_ADAPTER_NAME) is None

    enabled_settings = base.model_copy(
        update={
            "stripe_refund_adapter_enabled": True,
            "stripe_test_api_key": SecretStr(_SYNTHETIC_STRIPE_TEST_KEY),
            "stripe_api_base_url": "http://127.0.0.1:9110",
        }
    )
    enabled_reg = build_adapter_registry(enabled_settings)
    refund_enabled = enabled_reg.get("payment.refund")
    assert isinstance(refund_enabled, StripeRefundTestAdapter)
    # No silent fallback to mock for payment.refund when Stripe is enabled.
    mock_other = enabled_reg.get("inventory.read")
    assert isinstance(mock_other, MockExecutionAdapter)
    assert not mock_other.supports("payment.refund")

    # Conservative Stripe capabilities must remain untouched.
    caps = refund_enabled.capabilities
    assert caps.supports_outcome_lookup is True
    assert caps.supports_authoritative_absence is False
    assert caps.supports_retry_after_absent is False
    assert caps.supports_retry_after_failed is False
    assert caps.supports_outcome_verification is True


def test_api_routers_and_worker_share_identical_adapter_registry_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = get_settings()
    enabled_settings = base.model_copy(
        update={
            "stripe_refund_adapter_enabled": True,
            "stripe_test_api_key": SecretStr(_SYNTHETIC_STRIPE_TEST_KEY),
            "stripe_api_base_url": "http://127.0.0.1:9110",
        }
    )
    disabled_settings = base.model_copy(
        update={"stripe_refund_adapter_enabled": False, "stripe_test_api_key": None}
    )

    monkeypatch.setattr(exec_router, "_execution_service", None)
    monkeypatch.setattr(exec_router, "_verification_service", None)
    monkeypatch.setattr(exec_router, "_reconciliation_service", None)
    monkeypatch.setattr(recovery_router, "_recovery_service", None)

    monkeypatch.setattr(exec_router, "get_settings", lambda: enabled_settings)
    monkeypatch.setattr(recovery_router, "get_settings", lambda: enabled_settings)

    worker_reg = build_adapter_registry(enabled_settings)
    assert (
        exec_router._get_execution_service()._registry.get("payment.refund").name
        == worker_reg.get("payment.refund").name
        == STRIPE_ADAPTER_NAME
    )
    assert (
        exec_router._get_verification_service()._registry.get("payment.refund").name
        == STRIPE_ADAPTER_NAME
    )
    assert (
        exec_router._get_reconciliation_service()._registry.get("payment.refund").name
        == STRIPE_ADAPTER_NAME
    )
    assert (
        recovery_router._get_recovery_service()._registry.get("payment.refund").name
        == STRIPE_ADAPTER_NAME
    )

    # Switching settings dynamically switches routers back to mock without restart/stale global.
    monkeypatch.setattr(exec_router, "get_settings", lambda: disabled_settings)
    monkeypatch.setattr(recovery_router, "get_settings", lambda: disabled_settings)
    assert isinstance(
        exec_router._get_execution_service()._registry.get("payment.refund"),
        MockExecutionAdapter,
    )
    assert isinstance(
        recovery_router._get_recovery_service()._registry.get("payment.refund"),
        MockExecutionAdapter,
    )


def test_local_stripe_provider_contract_idempotency_auth_and_reset() -> None:
    with LocalStripeProvider() as provider:
        # Reject live credentials fail-closed.
        bad_resp = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers={"Authorization": f"Bearer {_SYNTHETIC_STRIPE_LIVE_KEY}"},
            data={"payment_intent": "pi_demo_123456", "amount": "1500"},
        )
        assert bad_resp.status_code == 401

        # Deterministic refund ID & Idempotency-Key deduplication.
        headers = {
            "Authorization": f"Bearer {_SYNTHETIC_STRIPE_TEST_KEY}",
            "Idempotency-Key": "ag_exec_demo_001",
        }
        r1 = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers=headers,
            data={"payment_intent": "pi_demo_123456", "amount": "1500"},
        )
        r2 = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers=headers,
            data={"payment_intent": "pi_demo_123456", "amount": "1500"},
        )
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r1.json()["id"] == "re_demo_000001"
        assert r2.json()["id"] == "re_demo_000001"
        snap = provider.snapshot()
        assert snap.side_effect_count == 1
        assert snap.post_request_count == 2
        assert _SYNTHETIC_STRIPE_TEST_KEY not in str(snap.to_dict())

        # Pending -> lookup -> settle -> succeeded.
        provider.set_mode("pending")
        r3 = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers={
                "Authorization": f"Bearer {_SYNTHETIC_STRIPE_TEST_KEY}",
                "Idempotency-Key": "ag_exec_demo_002",
            },
            data={"payment_intent": "pi_demo_123456", "amount": "2000"},
        )
        assert r3.status_code == 200
        assert r3.json()["id"] == "re_demo_000002"
        assert r3.json()["status"] == "pending"
        provider.settle_refund("re_demo_000002", status="succeeded")
        lookup = httpx.get(
            f"{provider.base_url}/v1/refunds/re_demo_000002",
            headers={"Authorization": f"Bearer {_SYNTHETIC_STRIPE_TEST_KEY}"},
        )
        assert lookup.status_code == 200
        assert lookup.json()["status"] == "succeeded"

        # Test-only reset restores sequence and counters cleanly.
        provider.reset()
        snap_after = provider.snapshot()
        assert snap_after.side_effect_count == 0
        assert snap_after.refund_ids == ()
        r_reset = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers=headers,
            data={"payment_intent": "pi_demo_123456", "amount": "1500"},
        )
        assert r_reset.json()["id"] == "re_demo_000001"

        # Missing refund returns 404 (never claims authoritative absence).
        missing = httpx.get(
            f"{provider.base_url}/v1/refunds/re_demo_999999",
            headers={"Authorization": f"Bearer {_SYNTHETIC_STRIPE_TEST_KEY}"},
        )
        assert missing.status_code == 404

        # Error modes produce zero side effects.
        provider.reset()
        provider.set_mode("error_400")
        e400 = httpx.post(
            f"{provider.base_url}/v1/refunds",
            headers=headers,
            data={"payment_intent": "pi_demo_123456", "amount": "1500"},
        )
        assert e400.status_code == 400
        assert provider.snapshot().side_effect_count == 0
