"""Pure, deterministic Risk Assessment Engine scorer (0-100)."""

from __future__ import annotations

from typing import Any

from app.core.enums import AgentEnvironment, RiskLevel
from app.modules.policy.evaluator import PolicyEvaluationResult
from app.modules.risk.factors import (
    score_action_sensitivity,
    score_context_completeness,
    score_financial_impact,
    score_policy_posture,
    score_reversibility,
    score_target_criticality,
)
from app.modules.risk.models import (
    SCORING_VERSION,
    RiskAssessmentResult,
    RiskScoringConfig,
)


def classify_risk_level(score: int, config: RiskScoringConfig | None = None) -> RiskLevel:
    """Map an integer score in [0, 100] to a RiskLevel using configured boundaries."""
    if isinstance(score, bool) or not isinstance(score, int) or not (0 <= score <= 100):
        raise ValueError(f"Risk score must be an integer between 0 and 100 (got {score!r}).")
    cfg = config or RiskScoringConfig()
    if score < cfg.medium_threshold:
        return RiskLevel.LOW
    if score < cfg.high_threshold:
        return RiskLevel.MEDIUM
    if score < cfg.critical_threshold:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def assess_risk(
    *,
    action_type: str,
    description: str | None,
    requested_payload: dict[str, Any],
    context: dict[str, Any],
    agent_environment: AgentEnvironment | str | None,
    policy_result: PolicyEvaluationResult | None = None,
    explicit_sensitivity: RiskLevel | None = None,
    config: RiskScoringConfig | None = None,
) -> RiskAssessmentResult:
    """Compute a deterministic, explainable 0-100 risk assessment across all six factors.

    Pure function: zero database access, zero network calls, zero LLM/ML calls,
    zero payload logging, zero timestamps or random values.
    """
    cfg = config or RiskScoringConfig()

    factors = (
        score_action_sensitivity(
            action_type=action_type,
            explicit_sensitivity=explicit_sensitivity,
            config=cfg,
        ),
        score_financial_impact(
            action_type=action_type,
            requested_payload=requested_payload,
            config=cfg,
        ),
        score_reversibility(
            action_type=action_type,
            config=cfg,
        ),
        score_target_criticality(
            requested_payload=requested_payload,
            config=cfg,
        ),
        score_policy_posture(
            policy_result=policy_result,
            config=cfg,
        ),
        score_context_completeness(
            action_type=action_type,
            description=description,
            agent_environment=agent_environment,
            requested_payload=requested_payload,
            context=context,
            policy_result=policy_result,
            config=cfg,
        ),
    )

    total_score = sum(factor.score for factor in factors)
    risk_level = classify_risk_level(total_score, cfg)
    reason_codes = tuple(sorted({factor.reason_code for factor in factors}))
    evaluated_policy_version = (
        policy_result.evaluated_policy_version if policy_result is not None else None
    )

    top_contributors = [
        f.factor_name for f in sorted(factors, key=lambda item: -item.score) if f.score > 0
    ][:3]
    if top_contributors:
        explanation = (
            f"Risk score {total_score}/100 ({risk_level.value}); "
            f"primary drivers: {', '.join(top_contributors)}."
        )
    else:
        explanation = (
            f"Risk score {total_score}/100 ({risk_level.value}); no risk factors elevated."
        )

    return RiskAssessmentResult(
        total_score=total_score,
        risk_level=risk_level,
        factor_results=factors,
        maximum_score=100,
        reason_codes=reason_codes,
        explanation=explanation,
        scoring_version=SCORING_VERSION,
        evaluated_policy_version=evaluated_policy_version,
    )
