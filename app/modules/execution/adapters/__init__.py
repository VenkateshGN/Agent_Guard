"""Execution adapter contracts, capability flags, registry, and deterministic mock adapter."""

from app.modules.execution.adapters.base import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterResult,
    ExecutionAdapter,
    ExecutionCommand,
    ReconciliationOutcome,
    VerificationCommand,
    VerificationDiscrepancy,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
)
from app.modules.execution.adapters.mock import MockExecutionAdapter
from app.modules.execution.adapters.registry import (
    DEFAULT_ADAPTER_REGISTRY,
    AdapterRegistry,
)

__all__ = [
    "AdapterCapabilities",
    "AdapterOutcome",
    "AdapterRegistry",
    "AdapterResult",
    "DEFAULT_ADAPTER_REGISTRY",
    "ExecutionAdapter",
    "ExecutionCommand",
    "MockExecutionAdapter",
    "ReconciliationOutcome",
    "VerificationCommand",
    "VerificationDiscrepancy",
    "VerificationOutcome",
    "VerificationReasonCode",
    "VerificationResult",
]
