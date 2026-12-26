"""Deterministic local Stripe-compatible test provider for Week 8 Step 8C demos & tests.

Loopback-only (`127.0.0.1`), stdlib-only, zero external network dependency, zero real payments.
"""

from examples.local_stripe_provider.server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    LocalStripeProvider,
    ProviderMode,
    ProviderStateSnapshot,
)

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "LocalStripeProvider",
    "ProviderMode",
    "ProviderStateSnapshot",
]
