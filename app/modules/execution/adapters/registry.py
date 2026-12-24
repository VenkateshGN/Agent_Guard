"""Registry mapping action_type identifiers to registered ExecutionAdapter instances."""

from __future__ import annotations

from app.modules.execution.adapters.base import ExecutionAdapter
from app.modules.execution.adapters.mock import MockExecutionAdapter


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


DEFAULT_ADAPTER_REGISTRY = AdapterRegistry(adapters=(MockExecutionAdapter(),))
