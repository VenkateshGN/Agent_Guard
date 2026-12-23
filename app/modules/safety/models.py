"""Data contracts for the pure, deterministic Action Safety Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class ActionLike(Protocol):
    """Minimal structural interface satisfied by ActionRequest ORM objects and test doubles."""

    action_type: str
    name: str
    description: str | None
    requested_payload: dict[str, Any]
    context: dict[str, Any]


@dataclass(frozen=True, slots=True)
class SafetyFinding:
    """Single deterministic safety finding with zero sensitive value leakage."""

    code: str
    path: str
    message: str


@dataclass(frozen=True, slots=True)
class SafetyResult:
    """Outcome of running universal action safety validation."""

    passed: bool
    findings: tuple[SafetyFinding, ...] = ()
    action_type_spec_found: bool = False

    @property
    def reason_codes(self) -> tuple[str, ...]:
        """Return sorted unique stable finding codes."""
        return tuple(sorted({finding.code for finding in self.findings}))


@dataclass(frozen=True, slots=True)
class ActionTypeSpec:
    """Structural (non-policy) specification for a known action_type.

    Contains only universal structural expectations — never business thresholds,
    allowed currencies, target permissions, or approval rules (those belong to Policy Engine).
    """

    action_type: str
    required_payload_fields: tuple[str, ...] = ()
    required_context_fields: tuple[str, ...] = ()
    field_types: dict[str, tuple[type, ...]] = field(default_factory=dict)
    non_negative_amount_fields: tuple[str, ...] = ()
    strictly_positive_amount_fields: tuple[str, ...] = ()
