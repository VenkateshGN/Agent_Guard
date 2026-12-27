"""Registry mapping action_type identifiers to registered ExecutionAdapter instances."""

from __future__ import annotations

from app.modules.execution.adapters.base import ExecutionAdapter
from app.modules.execution.adapters.mock import DEFAULT_MOCK_ACTION_TYPES, MockExecutionAdapter
from app.modules.execution.adapters.stripe_refund import (
    STRIPE_ADAPTER_NAME,
    SUPPORTED_ACTION_TYPE,
    StripeRefundTestAdapter,
)


class AdapterRegistry:
    """In-memory adapter registry that fails closed for unregistered action types."""

    def __init__(self, adapters: tuple[ExecutionAdapter, ...] = ()) -> None:
        self._adapters: list[ExecutionAdapter] = []
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: ExecutionAdapter) -> None:
        """Register an adapter instance."""
        self._adapters.append(adapter)

    def get(self, action_type: str) -> ExecutionAdapter | None:
        """Return the first registered adapter supporting ``action_type``, or None."""
        for adapter in self._adapters:
            if adapter.supports(action_type):
                return adapter
        return None

    def get_by_name(self, name: str) -> ExecutionAdapter | None:
        """Return the registered adapter matching ``name``, or None."""
        for adapter in self._adapters:
            if adapter.name == name:
                return adapter
        return None


DEFAULT_ADAPTER_REGISTRY = AdapterRegistry(adapters=(MockExecutionAdapter(),))


_NON_PRODUCTION_ENVS = frozenset({"development", "test"})


def build_adapter_registry(settings) -> AdapterRegistry:
    """Build an AdapterRegistry from trusted settings (no silent fallback, no mock in prod).

    ``MockExecutionAdapter`` is restricted strictly to ``development`` and ``test``
    environments. In ``staging`` and ``production``, unregistered action types fail closed.
    """
    app_env = getattr(settings, "app_env", None)
    allow_mock = app_env in _NON_PRODUCTION_ENVS
    if getattr(settings, "stripe_refund_adapter_enabled", False):
        if app_env == "production":
            raise ValueError(
                "StripeRefundTestAdapter cannot be registered in production; "
                "STRIPE_REFUND_ADAPTER_ENABLED=true is prohibited when APP_ENV=production."
            )
        api_key = settings.stripe_test_api_key
        if api_key is None:
            raise ValueError("STRIPE_TEST_API_KEY is required when Stripe adapter is enabled.")
        stripe_adapter = StripeRefundTestAdapter(
            api_key=api_key.get_secret_value(),
            api_base_url=settings.stripe_api_base_url,
            connect_timeout_seconds=settings.stripe_connect_timeout_seconds,
            read_timeout_seconds=settings.stripe_read_timeout_seconds,
            request_timeout_seconds=settings.stripe_request_timeout_seconds,
            max_refund_amount_minor=settings.stripe_max_refund_amount_minor,
            allow_http=allow_mock,
        )
        if allow_mock:
            # Exclude payment.refund from mock so Stripe failures NEVER silently fall back to mock.
            mock_other = MockExecutionAdapter(
                supported_action_types=DEFAULT_MOCK_ACTION_TYPES - {SUPPORTED_ACTION_TYPE}
            )
            return AdapterRegistry(adapters=(stripe_adapter, mock_other))
        return AdapterRegistry(adapters=(stripe_adapter,))
    if allow_mock:
        return DEFAULT_ADAPTER_REGISTRY
    return AdapterRegistry()


def build_adapter_env(adapter_name: str, settings) -> dict[str, str] | None:
    """Build narrowly scoped subprocess env ONLY for the Stripe worker (never unrelated ones)."""
    if adapter_name != STRIPE_ADAPTER_NAME:
        return None
    if not getattr(settings, "stripe_refund_adapter_enabled", False):
        return None
    if settings.stripe_test_api_key is None:
        return None
    return {
        "STRIPE_TEST_API_KEY": settings.stripe_test_api_key.get_secret_value(),
        "STRIPE_API_BASE_URL": settings.stripe_api_base_url,
        "STRIPE_CONNECT_TIMEOUT_SECONDS": str(settings.stripe_connect_timeout_seconds),
        "STRIPE_READ_TIMEOUT_SECONDS": str(settings.stripe_read_timeout_seconds),
        "STRIPE_REQUEST_TIMEOUT_SECONDS": str(settings.stripe_request_timeout_seconds),
        "STRIPE_MAX_REFUND_AMOUNT_MINOR": str(settings.stripe_max_refund_amount_minor),
    }
