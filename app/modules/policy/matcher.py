"""Deterministic action-type pattern matching and condition evaluation (no regex/eval)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from app.core.enums import AgentEnvironment, PolicyEffect
from app.modules.gateway.schemas import ACTION_TYPE_PATTERN
from app.modules.policy.schemas import PolicyRulesSchema

_PREFIX_WILDCARD_PATTERN = re.compile(r"^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*\.\*$")
_REVERSIBLE_EXACT = frozenset({"inventory.reserve"})
_REVERSIBLE_SUFFIXES = (".read", ".get", ".list", ".search", ".draft")
_MISSING = object()


@dataclass(frozen=True, slots=True)
class ConditionMatchResult:
    """Outcome of evaluating one validated policy's conditions against an action."""

    matched: bool
    reason_code: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


def validate_action_pattern(pattern: str) -> str:
    """Validate exact, dot-prefix wildcard (e.g. payment.*), or global wildcard (*) pattern."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > 120:
        raise ValueError("Invalid action_type pattern.")
    if pattern == "*":
        return pattern
    if "*" in pattern:
        if not _PREFIX_WILDCARD_PATTERN.fullmatch(pattern):
            raise ValueError("Malformed wildcard action_type pattern.")
        return pattern
    if not ACTION_TYPE_PATTERN.fullmatch(pattern):
        raise ValueError("Invalid exact action_type pattern.")
    return pattern


def matches_action_type(pattern: str, action_type: str) -> bool:
    """Return True when action_type matches a validated exact or wildcard policy pattern."""
    validated_pattern = validate_action_pattern(pattern)
    if validated_pattern == "*":
        return True
    if validated_pattern.endswith(".*"):
        prefix = validated_pattern[:-1]  # keeps trailing dot, e.g. "payment."
        return action_type.startswith(prefix) and len(action_type) > len(prefix)
    return action_type == validated_pattern


def is_action_reversible(action_type: str) -> bool:
    """Deterministically classify whether an action_type is reversible."""
    if action_type in _REVERSIBLE_EXACT:
        return True
    return action_type.endswith(_REVERSIBLE_SUFFIXES)


def extract_dot_path(data: dict[str, Any], path: str) -> tuple[bool, Any]:
    """Safely extract a nested dict field via dot path without confusing 0/False with missing."""
    current: Any = data
    for segment in path.split("."):
        if not isinstance(current, dict) or segment not in current:
            return False, _MISSING
        current = current[segment]
    return True, current


def _extract_strict_decimal(
    data: dict[str, Any],
    path: str,
) -> tuple[str, Decimal | None]:
    """Return (status, Decimal|None) where status is ok | missing | invalid_type | non_finite."""
    found, value = extract_dot_path(data, path)
    if not found or value is None:
        return "missing", None
    if isinstance(value, (bool, str)):
        return "invalid_type", None
    if isinstance(value, int):
        return "ok", Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return "non_finite", None
        return "ok", Decimal(str(value))
    if isinstance(value, Decimal):
        if not value.is_finite():
            return "non_finite", None
        return "ok", value
    return "invalid_type", None


def _is_field_present_and_non_blank(data: dict[str, Any], path: str) -> bool:
    found, value = extract_dot_path(data, path)
    if not found or value is None:
        return False
    return not (isinstance(value, str) and not value.strip())


def _has_any_condition(rules: PolicyRulesSchema) -> bool:
    return any(
        (
            rules.allowed_environments is not None,
            rules.min_amount is not None,
            rules.max_amount is not None,
            rules.allowed_currencies is not None,
            rules.allowed_targets is not None,
            rules.denied_targets is not None,
            bool(rules.required_payload_fields),
            bool(rules.required_context_fields),
            rules.require_reversibility,
        )
    )


def match_policy_conditions(
    *,
    effect: PolicyEffect,
    rules: PolicyRulesSchema,
    agent_environment: AgentEnvironment,
    action_type: str,
    requested_payload: dict[str, Any],
    context: dict[str, Any],
) -> ConditionMatchResult:
    """Evaluate all configured conditions on a validated policy against an action.

    Crucial DENY semantics:
    - An unconditional DENY (no conditions configured) matches unconditionally.
    - A conditional DENY (e.g., min_amount=500 or denied_targets) matches ONLY when its
      configured conditions are actually satisfied; missing data produces a non-match
      reason rather than silently turning a conditional DENY into an unconditional block.
    - Safe metadata only: never puts raw payload values or secret strings into reasons/details.
    """
    if not _has_any_condition(rules):
        return ConditionMatchResult(
            matched=True,
            reason_code="UNCONDITIONAL_POLICY_MATCH",
            reason="Policy has no conditional restrictions and matched action_type.",
            details={"effect": effect.value},
        )

    matched_checks: list[str] = []

    # 1. Environment condition.
    if rules.allowed_environments is not None:
        if agent_environment not in rules.allowed_environments:
            return ConditionMatchResult(
                matched=False,
                reason_code="ENVIRONMENT_NOT_ALLOWED",
                reason="Agent environment is not included in allowed_environments.",
                details={"agent_environment": agent_environment.value},
            )
        matched_checks.append("allowed_environments")

    # 2. Required payload & context fields.
    for req_field in rules.required_payload_fields:
        if not _is_field_present_and_non_blank(requested_payload, req_field):
            return ConditionMatchResult(
                matched=False,
                reason_code="MISSING_REQUIRED_PAYLOAD_FIELD",
                reason="A policy-required payload field is missing or blank.",
                details={"field_path": f"requested_payload.{req_field}"},
            )
    if rules.required_payload_fields:
        matched_checks.append("required_payload_fields")

    for req_ctx in rules.required_context_fields:
        if not _is_field_present_and_non_blank(context, req_ctx):
            return ConditionMatchResult(
                matched=False,
                reason_code="MISSING_REQUIRED_CONTEXT_FIELD",
                reason="A policy-required context field is missing or blank.",
                details={"field_path": f"context.{req_ctx}"},
            )
    if rules.required_context_fields:
        matched_checks.append("required_context_fields")

    # 3. Reversibility condition.
    if rules.require_reversibility:
        if not is_action_reversible(action_type):
            return ConditionMatchResult(
                matched=False,
                reason_code="ACTION_NOT_REVERSIBLE",
                reason="Policy requires a reversible action type.",
                details={"reversible": False},
            )
        matched_checks.append("require_reversibility")

    # 4. Target conditions (denied_targets always overrides allowed_targets).
    if rules.allowed_targets is not None or rules.denied_targets is not None:
        found_target, raw_target = extract_dot_path(requested_payload, rules.target_field)
        if not found_target or raw_target is None or not isinstance(raw_target, str):
            if effect is PolicyEffect.DENY and rules.allowed_targets is not None:
                return ConditionMatchResult(
                    matched=True,
                    reason_code="MISSING_TARGET_FOR_DENY_CONDITION",
                    reason=(
                        "Target field is missing or invalid; DENY policy with allowed_targets "
                        "fails closed."
                    ),
                    details={"field_path": f"requested_payload.{rules.target_field}"},
                )
            return ConditionMatchResult(
                matched=False,
                reason_code="MISSING_TARGET_FOR_CONDITION",
                reason="Target field is missing or invalid for condition evaluation.",
                details={"field_path": f"requested_payload.{rules.target_field}"},
            )
        target_val = raw_target.strip()
        if not target_val:
            if effect is PolicyEffect.DENY and rules.allowed_targets is not None:
                return ConditionMatchResult(
                    matched=True,
                    reason_code="MISSING_TARGET_FOR_DENY_CONDITION",
                    reason=(
                        "Target field is blank; DENY policy with allowed_targets fails closed."
                    ),
                    details={"field_path": f"requested_payload.{rules.target_field}"},
                )
            return ConditionMatchResult(
                matched=False,
                reason_code="MISSING_TARGET_FOR_CONDITION",
                reason="Target field is blank for condition evaluation.",
                details={"field_path": f"requested_payload.{rules.target_field}"},
            )

        if effect is PolicyEffect.DENY:
            in_denied = rules.denied_targets is not None and target_val in rules.denied_targets
            in_allowed = rules.allowed_targets is not None and target_val in rules.allowed_targets
            if in_denied:
                # Explicit denied_targets always overrides allowed_targets.
                matched_checks.append("target")
            elif rules.allowed_targets is not None:
                # DENY with allowed_targets matches every target OUTSIDE allowed_targets.
                if in_allowed:
                    return ConditionMatchResult(
                        matched=False,
                        reason_code="TARGET_IN_ALLOWED_LIST",
                        reason="Action target is exempt via allowed_targets.",
                        details={"field_path": f"requested_payload.{rules.target_field}"},
                    )
                matched_checks.append("target")
            else:
                # DENY with denied_targets only does not match unlisted targets.
                return ConditionMatchResult(
                    matched=False,
                    reason_code="TARGET_NOT_IN_DENIED_LIST",
                    reason="Action target is not listed in denied_targets.",
                    details={"field_path": f"requested_payload.{rules.target_field}"},
                )
        else:
            if rules.denied_targets is not None and target_val in rules.denied_targets:
                return ConditionMatchResult(
                    matched=False,
                    reason_code="TARGET_DENIED",
                    reason="Action target is explicitly listed in denied_targets.",
                    details={"field_path": f"requested_payload.{rules.target_field}"},
                )
            if rules.allowed_targets is not None and target_val not in rules.allowed_targets:
                return ConditionMatchResult(
                    matched=False,
                    reason_code="TARGET_NOT_ALLOWED",
                    reason="Action target is not in allowed_targets.",
                    details={"field_path": f"requested_payload.{rules.target_field}"},
                )
            matched_checks.append("target")

    # 5. Currency condition (strict uppercase comparison, no silent coercion).
    if rules.allowed_currencies is not None:
        found_curr, raw_curr = extract_dot_path(requested_payload, rules.currency_field)
        if not found_curr or raw_curr is None or not isinstance(raw_curr, str):
            return ConditionMatchResult(
                matched=False,
                reason_code="MISSING_CURRENCY_FOR_CONDITION",
                reason="Currency field is missing or invalid for condition evaluation.",
                details={"field_path": f"requested_payload.{rules.currency_field}"},
            )
        if raw_curr not in rules.allowed_currencies:
            return ConditionMatchResult(
                matched=False,
                reason_code="CURRENCY_NOT_ALLOWED",
                reason="Currency is not in the policy allowed_currencies list.",
                details={"field_path": f"requested_payload.{rules.currency_field}"},
            )
        matched_checks.append("allowed_currencies")

    # 6. Amount conditions (Decimal-safe, rejects bool/str/NaN/Infinity, preserves 0 vs missing).
    if rules.min_amount is not None or rules.max_amount is not None:
        amt_status, amt_value = _extract_strict_decimal(requested_payload, rules.amount_field)
        if amt_status == "missing":
            if effect is PolicyEffect.DENY:
                return ConditionMatchResult(
                    matched=True,
                    reason_code="MISSING_AMOUNT_FOR_DENY_CONDITION",
                    reason=(
                        "Amount field is missing; conditional DENY policy fails closed "
                        "to prevent bypassing amount bounds."
                    ),
                    details={"field_path": f"requested_payload.{rules.amount_field}"},
                )
            return ConditionMatchResult(
                matched=False,
                reason_code="MISSING_AMOUNT_FOR_CONDITION",
                reason="Amount field is missing for condition evaluation.",
                details={"field_path": f"requested_payload.{rules.amount_field}"},
            )
        if amt_status != "ok" or amt_value is None:
            if effect is PolicyEffect.DENY:
                return ConditionMatchResult(
                    matched=True,
                    reason_code="INVALID_AMOUNT_FOR_DENY_CONDITION",
                    reason=(
                        "Amount field is invalid; conditional DENY policy fails closed "
                        "to prevent bypassing amount bounds."
                    ),
                    details={"field_path": f"requested_payload.{rules.amount_field}"},
                )
            return ConditionMatchResult(
                matched=False,
                reason_code="INVALID_AMOUNT_FOR_CONDITION",
                reason="Amount field is not a finite numeric value.",
                details={"field_path": f"requested_payload.{rules.amount_field}"},
            )
        if rules.min_amount is not None and amt_value < rules.min_amount:
            return ConditionMatchResult(
                matched=False,
                reason_code="AMOUNT_BELOW_MINIMUM",
                reason="Action amount is below the policy minimum threshold.",
                details={"field_path": f"requested_payload.{rules.amount_field}"},
            )
        if rules.max_amount is not None and amt_value > rules.max_amount:
            return ConditionMatchResult(
                matched=False,
                reason_code="AMOUNT_ABOVE_MAXIMUM",
                reason="Action amount exceeds the policy maximum threshold.",
                details={"field_path": f"requested_payload.{rules.amount_field}"},
            )
        matched_checks.append("amount_bounds")

    return ConditionMatchResult(
        matched=True,
        reason_code="CONDITIONS_MATCHED",
        reason="All configured policy conditions matched.",
        details={"matched_checks": matched_checks},
    )
