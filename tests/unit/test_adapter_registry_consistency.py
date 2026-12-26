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


@pytest.mark.parametrize("env_name", ("staging", "production"))
def test_build_adapter_registry_never_registers_mock_in_staging_or_prod(env_name: str) -> None:
    base = get_settings()

    disabled_settings = base.model_copy(
        update={
            "app_env": env_name,
            "stripe_refund_adapter_enabled": False,
            "stripe_test_api_key": None,
        }
    )
    disabled_reg = build_adapter_registry(disabled_settings)
    assert disabled_reg.get("payment.refund") is None
    assert disabled_reg.get("inventory.read") is None
    assert disabled_reg.get("payment.payout") is None
    assert disabled_reg.get_by_name("mock-adapter") is None
    assert disabled_reg.get_by_name(STRIPE_ADAPTER_NAME) is None


def test_staging_allows_stripe_test_adapter_without_mock() -> None:
    base = get_settings()
    enabled_settings = base.model_copy(
        update={
            "app_env": "staging",
            "stripe_refund_adapter_enabled": True,
            "stripe_test_api_key": SecretStr(_SYNTHETIC_STRIPE_TEST_KEY),
            "stripe_api_base_url": "https://api.stripe.com",
        }
    )
    enabled_reg = build_adapter_registry(enabled_settings)
    assert isinstance(enabled_reg.get("payment.refund"), StripeRefundTestAdapter)
    assert enabled_reg.get("inventory.read") is None
    assert enabled_reg.get("payment.payout") is None
    assert enabled_reg.get_by_name("mock-adapter") is None

    # Enabled real adapter without required key must fail fast.
    missing_key_settings = base.model_copy(
        update={
            "app_env": "staging",
            "stripe_refund_adapter_enabled": True,
            "stripe_test_api_key": None,
            "stripe_api_base_url": "https://api.stripe.com",
        }
    )
    with pytest.raises(ValueError, match="STRIPE_TEST_API_KEY"):
        build_adapter_registry(missing_key_settings)


def test_production_rejects_stripe_test_adapter_regardless_of_key() -> None:
    from pydantic import ValidationError

    from app.core.config import Settings

    base_prod_kwargs = {
        "_env_file": None,
        "app_env": "production",
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "reviewer_auth_mode": "oidc",
        "oidc_issuer": "https://idp.example.com/",
        "oidc_audience": "agentguard-api",
        "oidc_jwks_url": "https://idp.example.com/.well-known/jwks.json",
        "stripe_refund_adapter_enabled": True,
        "stripe_api_base_url": "https://api.stripe.com",
    }

    # Settings validation rejects production + StripeRefundTestAdapter with test key or no key.
    with pytest.raises(ValidationError, match="prohibited in production"):
        Settings(**base_prod_kwargs, stripe_test_api_key=SecretStr(_SYNTHETIC_STRIPE_TEST_KEY))
    with pytest.raises(ValidationError, match="prohibited in production"):
        Settings(**base_prod_kwargs, stripe_test_api_key=None)
    with pytest.raises(ValidationError, match="Live-mode Stripe credentials"):
        Settings(**base_prod_kwargs, stripe_test_api_key=SecretStr(_SYNTHETIC_STRIPE_LIVE_KEY))

    # Registry builder also fails closed if Settings validation was bypassed via model_copy.
    base = get_settings()
    for key_val in (SecretStr(_SYNTHETIC_STRIPE_TEST_KEY), None):
        bypassed = base.model_copy(
            update={
                "app_env": "production",
                "stripe_refund_adapter_enabled": True,
                "stripe_test_api_key": key_val,
                "stripe_api_base_url": "https://api.stripe.com",
            }
        )
        with pytest.raises(ValueError, match="cannot be registered in production"):
            build_adapter_registry(bypassed)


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
