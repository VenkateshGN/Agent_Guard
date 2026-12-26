"""Six independent, pure, deterministic risk-factor evaluators."""

from __future__ import annotations

import math
from decimal import Decimal
from typing import Any

from app.core.enums import AgentEnvironment, PolicyEffect, RiskLevel
from app.modules.policy.evaluator import PolicyEvaluationResult
from app.modules.risk.models import (
    ReversibilityClass,
    RiskFactorResult,
    RiskScoringConfig,
    TargetCriticalityClass,
)

# Deterministic fallback sensitivity metadata by exact action_type or dot-prefix.
_SENSITIVITY_EXACT: dict[str, RiskLevel] = {
    "inventory.read": RiskLevel.LOW,
    "orders.read": RiskLevel.LOW,
    "products.read": RiskLevel.LOW,
    "inventory.reserve": RiskLevel.MEDIUM,
    "order.cancel": RiskLevel.MEDIUM,
    "payment.refund": RiskLevel.HIGH,
    "payment.payout": RiskLevel.CRITICAL,
    "admin.delete_database": RiskLevel.CRITICAL,
}
_SENSITIVITY_PREFIXES: tuple[tuple[str, RiskLevel], ...] = (
    ("admin.", RiskLevel.CRITICAL),
    ("auth.", RiskLevel.CRITICAL),
    ("iam.", RiskLevel.CRITICAL),
    ("payment.", RiskLevel.HIGH),
)
_SENSITIVITY_RATIOS: dict[RiskLevel, Decimal] = {
    RiskLevel.LOW: Decimal("0"),
    RiskLevel.MEDIUM: Decimal("8") / Decimal("25"),
    RiskLevel.HIGH: Decimal("17") / Decimal("25"),
    RiskLevel.CRITICAL: Decimal("1"),
}

# Explicit financial action types/prefixes (avoids naive substring checks).
_FINANCIAL_PREFIXES: tuple[str, ...] = ("payment.", "billing.", "refund.", "payout.", "invoice.")

# Explicit trusted reversibility registry (never trusts caller-provided booleans or 'read' text).
_REVERSIBILITY_MAP: dict[str, ReversibilityClass] = {
    "inventory.read": ReversibilityClass.FULLY_REVERSIBLE,
    "orders.read": ReversibilityClass.FULLY_REVERSIBLE,
    "products.read": ReversibilityClass.FULLY_REVERSIBLE,
    "inventory.reserve": ReversibilityClass.COMPENSATABLE,
    "payment.refund": ReversibilityClass.PARTIALLY_REVERSIBLE,
    "order.cancel": ReversibilityClass.PARTIALLY_REVERSIBLE,
    "payment.payout": ReversibilityClass.IRREVERSIBLE,
    "admin.delete_database": ReversibilityClass.IRREVERSIBLE,
    "notifications.send": ReversibilityClass.IRREVERSIBLE,
}
_REVERSIBILITY_RATIOS: dict[ReversibilityClass, Decimal] = {
    ReversibilityClass.FULLY_REVERSIBLE: Decimal("0"),
    ReversibilityClass.COMPENSATABLE: Decimal("5") / Decimal("15"),
    ReversibilityClass.PARTIALLY_REVERSIBLE: Decimal("10") / Decimal("15"),
    ReversibilityClass.IRREVERSIBLE: Decimal("1"),
    ReversibilityClass.UNKNOWN: Decimal("12") / Decimal("15"),
}

_TARGET_RATIOS: dict[TargetCriticalityClass, Decimal] = {
    TargetCriticalityClass.ORDINARY: Decimal("2") / Decimal("10"),
    TargetCriticalityClass.UNKNOWN: Decimal("5") / Decimal("10"),
    TargetCriticalityClass.SENSITIVE: Decimal("6") / Decimal("10"),
    TargetCriticalityClass.CRITICAL: Decimal("1"),
}

# Only recognized operational context keys count toward completeness (irrelevant keys ignored).
_RECOGNIZED_CONTEXT_KEYS = frozenset(
    {"ticket_id", "request_source", "channel", "order_ref", "reason"}
)
_READ_ONLY_ACTIONS = frozenset({"inventory.read", "orders.read", "products.read"})


def _scale(ratio: Decimal, max_score: int) -> int:
    """Scale a [0, 1] ratio into an integer score clamped strictly to [0, max_score]."""
    raw = int((ratio * Decimal(max_score)).quantize(Decimal("1")))
    return max(0, min(max_score, raw))


def is_financial_action(action_type: str) -> bool:
    """Return True only for explicitly defined financial action prefixes."""
    return action_type.startswith(_FINANCIAL_PREFIXES)


def _to_strict_decimal(value: Any) -> Decimal:
    """Convert int/float/Decimal strictly; reject bool, str, NaN, and Infinity."""
    if isinstance(value, bool):
        raise ValueError("Boolean is not a valid financial amount.")
    if isinstance(value, str):
        raise ValueError("Numeric string is not accepted as a financial amount.")
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Financial amount must be finite.")
        return Decimal(str(value))
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Financial amount must be finite.")
        return value
    raise ValueError(f"Unsupported financial amount type: {type(value).__name__}")


def score_action_sensitivity(
    *,
    action_type: str,
    explicit_sensitivity: RiskLevel | None,
    config: RiskScoringConfig,
) -> RiskFactorResult:
    """Score action sensitivity (default max 25) using explicit RiskLevel or exact fallback."""
    max_score = config.weight_sensitivity
    if explicit_sensitivity is not None:
        if not isinstance(explicit_sensitivity, RiskLevel):
            raise ValueError("explicit_sensitivity must be a RiskLevel enum value.")
        return RiskFactorResult(
            factor_name="action_sensitivity",
            category=explicit_sensitivity.value,
            score=_scale(_SENSITIVITY_RATIOS[explicit_sensitivity], max_score),
            max_score=max_score,
            reason_code=f"SENSITIVITY_{explicit_sensitivity.value}",
            explanation=f"Policy-defined action sensitivity is {explicit_sensitivity.value}.",
        )

    fallback = _SENSITIVITY_EXACT.get(action_type)
    if fallback is None:
        for prefix, level in _SENSITIVITY_PREFIXES:
            if action_type.startswith(prefix):
                fallback = level
                break

    if fallback is not None:
        return RiskFactorResult(
            factor_name="action_sensitivity",
            category=fallback.value,
            score=_scale(_SENSITIVITY_RATIOS[fallback], max_score),
            max_score=max_score,
            reason_code=f"SENSITIVITY_FALLBACK_{fallback.value}",
            explanation=f"Deterministic action-type sensitivity classified as {fallback.value}.",
        )

    # Unknown sensitivity must NOT silently default to LOW.
    return RiskFactorResult(
        factor_name="action_sensitivity",
        category="UNKNOWN",
        score=_scale(_SENSITIVITY_RATIOS[RiskLevel.HIGH], max_score),
        max_score=max_score,
        reason_code="SENSITIVITY_UNKNOWN",
        explanation="Action sensitivity is unknown; applying conservative elevated score.",
    )


def score_financial_impact(
    *,
    action_type: str,
    requested_payload: dict[str, Any],
    config: RiskScoringConfig,
) -> RiskFactorResult:
    """Score financial impact (default max 30) with strict currency and Decimal rules."""
    max_score = config.weight_financial
    financial = is_financial_action(action_type)
    has_amount_key = "amount" in requested_payload and requested_payload["amount"] is not None

    if not financial and not has_amount_key:
        return RiskFactorResult(
            factor_name="financial_impact",
            category="NON_FINANCIAL",
            score=0,
            max_score=max_score,
            reason_code="NON_FINANCIAL_ACTION",
            explanation="Action is not classified as financial and carries no amount.",
        )

    if not has_amount_key:
        return RiskFactorResult(
            factor_name="financial_impact",
            category="AMOUNT_MISSING",
            score=max_score,
            max_score=max_score,
            reason_code="FINANCIAL_AMOUNT_MISSING",
            explanation=(
                "Financial action is missing a numeric amount; scored conservatively at maximum."
            ),
        )

    amount = _to_strict_decimal(requested_payload["amount"])
    if amount == 0:
        return RiskFactorResult(
            factor_name="financial_impact",
            category="ZERO_AMOUNT",
            score=0,
            max_score=max_score,
            reason_code="FINANCIAL_AMOUNT_ZERO",
            explanation="Financial amount is zero.",
        )

    if amount < 0:
        return RiskFactorResult(
            factor_name="financial_impact",
            category="NEGATIVE_AMOUNT",
            score=max_score,
            max_score=max_score,
            reason_code="FINANCIAL_AMOUNT_NEGATIVE",
            explanation="Negative financial amount carries maximum impact risk.",
        )

    raw_currency = requested_payload.get("currency")
    if not isinstance(raw_currency, str) or not raw_currency.strip():
        return RiskFactorResult(
            factor_name="financial_impact",
            category="CURRENCY_MISSING",
            score=_scale(Decimal("20") / Decimal("30"), max_score),
            max_score=max_score,
            reason_code="FINANCIAL_CURRENCY_MISSING",
            explanation="Financial action is missing currency metadata.",
        )

    if raw_currency != config.financial_base_currency:
        return RiskFactorResult(
            factor_name="financial_impact",
            category="UNSUPPORTED_CURRENCY",
            score=_scale(Decimal("22") / Decimal("30"), max_score),
            max_score=max_score,
            reason_code="FINANCIAL_CURRENCY_UNSUPPORTED",
            explanation=(
                "Financial currency does not match configured base currency; "
                "no cross-currency comparison performed."
            ),
        )

    if amount < config.financial_band_low_max:
        ratio, category, code = Decimal("5") / Decimal("30"), "BAND_LOW", "FINANCIAL_BAND_LOW"
    elif amount < config.financial_band_medium_max:
        ratio, category, code = (
            Decimal("15") / Decimal("30"),
            "BAND_MEDIUM",
            "FINANCIAL_BAND_MEDIUM",
        )
    elif amount < config.financial_band_high_max:
        ratio, category, code = Decimal("25") / Decimal("30"), "BAND_HIGH", "FINANCIAL_BAND_HIGH"
    else:
        ratio, category, code = Decimal("1"), "BAND_CRITICAL", "FINANCIAL_BAND_CRITICAL"

    return RiskFactorResult(
        factor_name="financial_impact",
        category=category,
        score=_scale(ratio, max_score),
        max_score=max_score,
        reason_code=code,
        explanation=f"Financial amount falls in configured risk band {category}.",
    )


def score_reversibility(
    *,
    action_type: str,
    config: RiskScoringConfig,
) -> RiskFactorResult:
    """Score reversibility (default max 15) from trusted action-type metadata only."""
    max_score = config.weight_reversibility
    classification = _REVERSIBILITY_MAP.get(action_type, ReversibilityClass.UNKNOWN)
    if classification is ReversibilityClass.UNKNOWN:
        explanation = "Action reversibility is unknown; applying conservative elevated score."
    else:
        explanation = f"Action reversibility classified as {classification.value}."
    return RiskFactorResult(
        factor_name="reversibility",
        category=classification.value,
        score=_scale(_REVERSIBILITY_RATIOS[classification], max_score),
        max_score=max_score,
        reason_code=f"REVERSIBILITY_{classification.value}",
        explanation=explanation,
    )


def score_target_criticality(
    *,
    requested_payload: dict[str, Any],
    config: RiskScoringConfig,
) -> RiskFactorResult:
    """Score target criticality (default max 10) via exact configured identifier lookup."""
    max_score = config.weight_target_criticality
    raw_target = requested_payload.get("target")
    if not isinstance(raw_target, str) or not raw_target.strip():
        classification = TargetCriticalityClass.UNKNOWN
        explanation = "Target resource identifier is unavailable; applying unknown risk score."
        code = "TARGET_CRITICALITY_UNKNOWN"
    else:
        normalized = raw_target.strip()
        classification = config.target_classifications.get(
            normalized, TargetCriticalityClass.UNKNOWN
        )
        if classification is TargetCriticalityClass.UNKNOWN:
            explanation = "Target resource is not classified; applying unknown risk score."
            code = "TARGET_CRITICALITY_UNKNOWN"
        else:
            explanation = f"Target resource classified as {classification.value}."
            code = f"TARGET_CRITICALITY_{classification.value}"

    return RiskFactorResult(
        factor_name="target_criticality",
        category=classification.value,
        score=_scale(_TARGET_RATIOS[classification], max_score),
        max_score=max_score,
        reason_code=code,
        explanation=explanation,
    )


def score_policy_posture(
    *,
    policy_result: PolicyEvaluationResult | None,
    config: RiskScoringConfig,
) -> RiskFactorResult:
    """Score permission and policy posture (default max 10); never overrides DENY."""
    max_score = config.weight_policy_posture
    if policy_result is None:
        return RiskFactorResult(
            factor_name="permission_and_policy_posture",
            category="UNKNOWN",
            score=max_score,
            max_score=max_score,
            reason_code="POLICY_POSTURE_UNKNOWN",
            explanation="Policy evaluation result is unavailable; applying maximum posture risk.",
        )

    effect = policy_result.final_effect
    if effect is PolicyEffect.DENY:
        return RiskFactorResult(
            factor_name="permission_and_policy_posture",
            category="DENY",
            score=max_score,
            max_score=max_score,
            reason_code="POLICY_POSTURE_DENY",
            explanation="Policy evaluation returned DENY (risk score never overrides denial).",
        )

    if effect is PolicyEffect.REQUIRE_APPROVAL:
        return RiskFactorResult(
            factor_name="permission_and_policy_posture",
            category="REQUIRE_APPROVAL",
            score=max_score,
            max_score=max_score,
            reason_code="POLICY_POSTURE_REQUIRE_APPROVAL",
            explanation="Matching policy requires human approval before execution.",
        )

    # PolicyEffect.ALLOW: distinguish unconstrained ALLOW vs ALLOW tightened by a risk cap.
    default_cap = config.high_threshold - 1
    if policy_result.effective_max_risk_score_for_auto_approve < default_cap:
        return RiskFactorResult(
            factor_name="permission_and_policy_posture",
            category="ALLOW_WITH_RISK_CAP",
            score=_scale(Decimal("4") / Decimal("10"), max_score),
            max_score=max_score,
            reason_code="POLICY_POSTURE_ALLOW_CONSTRAINED",
            explanation="Matching ALLOW policy applies a stricter auto-approve risk cap.",
        )

    return RiskFactorResult(
        factor_name="permission_and_policy_posture",
        category="ALLOW",
        score=0,
        max_score=max_score,
        reason_code="POLICY_POSTURE_ALLOW",
        explanation="Action matched an explicit ALLOW policy.",
    )


def score_context_completeness(
    *,
    action_type: str,
    description: str | None,
    agent_environment: AgentEnvironment | str | None,
    requested_payload: dict[str, Any],
    context: dict[str, Any],
    policy_result: PolicyEvaluationResult | None,
    config: RiskScoringConfig,
) -> RiskFactorResult:
    """Score completeness of required operational metadata (irrelevant keys are ignored)."""
    max_score = config.weight_context_completeness
    missing = 0

    if not isinstance(description, str) or not description.strip():
        missing += 1

    if agent_environment is None or (
        isinstance(agent_environment, str) and not agent_environment.strip()
    ):
        missing += 1

    if action_type not in _READ_ONLY_ACTIONS:
        target = requested_payload.get("target")
        if not isinstance(target, str) or not target.strip():
            missing += 1

    if policy_result is None:
        missing += 1

    has_recognized_context = any(
        key in _RECOGNIZED_CONTEXT_KEYS
        and val is not None
        and not (isinstance(val, str) and not val.strip())
        for key, val in context.items()
    )
    if not has_recognized_context:
        missing += 1

    if is_financial_action(action_type):
        has_amt = requested_payload.get("amount") is not None
        curr = requested_payload.get("currency")
        has_curr = isinstance(curr, str) and bool(curr.strip())
        if not (has_amt and has_curr):
            missing += 1

    if missing == 0:
        ratio, category, code = Decimal("0"), "COMPLETE", "CONTEXT_COMPLETE"
    elif missing == 1:
        ratio, category, code = Decimal("4") / Decimal("10"), "MOSTLY_COMPLETE", "CONTEXT_PARTIAL"
    elif missing == 2:
        ratio, category, code = Decimal("7") / Decimal("10"), "INCOMPLETE", "CONTEXT_INCOMPLETE"
    else:
        ratio, category, code = Decimal("1"), "HIGHLY_INCOMPLETE", "CONTEXT_MISSING"

    return RiskFactorResult(
        factor_name="context_completeness",
        category=category,
        score=_scale(ratio, max_score),
        max_score=max_score,
        reason_code=code,
        explanation=f"Context completeness classified as {category} ({missing} missing items).",
    )
