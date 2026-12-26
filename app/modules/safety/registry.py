"""Extensible registry of structural (non-policy) specifications by action_type."""

from __future__ import annotations

from decimal import Decimal

from app.modules.safety.models import ActionTypeSpec

_NUMERIC_TYPES: tuple[type, ...] = (int, float, Decimal)


class ActionTypeRegistry:
    """In-memory registry mapping known action_type names to structural ActionTypeSpecs."""

    def __init__(self, specs: tuple[ActionTypeSpec, ...] = ()) -> None:
        self._specs: dict[str, ActionTypeSpec] = {}
        for spec in specs:
            self.register(spec)

    def register(self, spec: ActionTypeSpec) -> None:
        """Register or replace a structural specification for an action_type."""
        self._specs[spec.action_type] = spec

    def get(self, action_type: str) -> ActionTypeSpec | None:
        """Return the registered spec for action_type, or None for unknown action types."""
        return self._specs.get(action_type)

    def registered_types(self) -> tuple[str, ...]:
        """Return sorted registered action_type identifiers."""
        return tuple(sorted(self._specs))


# Minimal default structural specs — policy limits, currencies, and permissions belong to Step 3C.
DEFAULT_ACTION_TYPE_REGISTRY = ActionTypeRegistry(
    specs=(
        ActionTypeSpec(
            action_type="payment.refund",
            required_payload_fields=("order_id", "amount"),
            field_types={
                "order_id": (str,),
                "amount": _NUMERIC_TYPES,
            },
            strictly_positive_amount_fields=("amount",),
        ),
        ActionTypeSpec(
            action_type="payment.payout",
            required_payload_fields=("amount",),
            field_types={
                "amount": _NUMERIC_TYPES,
            },
            non_negative_amount_fields=("amount",),
        ),
        ActionTypeSpec(
            action_type="inventory.read",
        ),
    )
)
