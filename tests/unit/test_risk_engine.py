"""Comprehensive offline unit tests for the Risk Assessment Engine (Week 3, Step 3D)."""

from __future__ import annotations

import json
from decimal import Decimal
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.enums import AgentEnvironment, PolicyEffect, RiskLevel
from app.modules.policy.evaluator import PolicyEvaluationResult
from app.modules.risk import (
    RiskScoringConfig,
    TargetCriticalityClass,
    assess_risk,
    classify_risk_level,
)
from app.modules.risk.factors import (
    score_action_sensitivity,
    score_context_completeness,
    score_financial_impact,
    score_policy_posture,
    score_reversibility,
    score_target_criticality,
)

TEST_DB_URL = "postgresql+psycopg://agentguard:secret@localhost:5433/agentguard"
TEST_PEPPER = "risk-unit-test-pepper-minimum-32-characters-long"


def _make_policy_result(
    effect: PolicyEffect,
    *,
    version: int | None = 1,
    risk_cap: int = 49,
) -> PolicyEvaluationResult:
    return PolicyEvaluationResult(
        final_effect=effect,
        reason_code=f"MATCHED_{effect.value}_POLICY",
        explanation=f"Policy returned {effect.value}.",
        winning_policy_id=str(uuid4()) if version is not None else None,
        winning_policy_name="test-policy" if version is not None else None,
        winning_policy_version=version,
        evaluated_policy_version=version,
        effective_max_risk_score_for_auto_approve=risk_cap,
        effective_approval_timeout_minutes=60 if effect is PolicyEffect.REQUIRE_APPROVAL else None,
        approval_reason="Needs approval" if effect is PolicyEffect.REQUIRE_APPROVAL else None,
        matched_policies=(),
        non_matched_policies=(),
        invalid_policies=(),
        snapshot={"snapshot_version": 1, "final_effect": effect.value},
    )


# ---------------------------------------------------------------------------
# 1. Action sensitivity (max 25)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "expected"),
    [
        (RiskLevel.LOW, 0),
        (RiskLevel.MEDIUM, 8),
        (RiskLevel.HIGH, 17),
        (RiskLevel.CRITICAL, 25),
    ],
)
def test_action_sensitivity_explicit_levels(level: RiskLevel, expected: int) -> None:
    cfg = RiskScoringConfig()
    res = score_action_sensitivity(action_type="custom.op", explicit_sensitivity=level, config=cfg)
    assert res.score == expected
    assert res.max_score == 25
    assert res.category == level.value


def test_action_sensitivity_unknown_and_invalid() -> None:
    cfg = RiskScoringConfig()
    unknown = score_action_sensitivity(
        action_type="custom.mystery_op", explicit_sensitivity=None, config=cfg
    )
    assert unknown.category == "UNKNOWN"
    assert unknown.reason_code == "SENSITIVITY_UNKNOWN"
    assert unknown.score == 17  # conservative elevated, never silently LOW (0)
    assert 0 <= unknown.score <= unknown.max_score

    with pytest.raises(ValueError, match="RiskLevel"):
        score_action_sensitivity(
            action_type="custom.op",
            explicit_sensitivity="LOW",  # type: ignore[arg-type]
            config=cfg,
        )


# ---------------------------------------------------------------------------
# 2. Financial impact (max 30)
# ---------------------------------------------------------------------------


def test_financial_impact_bands_missing_currency_and_zero() -> None:
    cfg = RiskScoringConfig()
    non_fin = score_financial_impact(action_type="inventory.read", requested_payload={}, config=cfg)
    assert non_fin.score == 0
    assert non_fin.reason_code == "NON_FINANCIAL_ACTION"

    zero = score_financial_impact(
        action_type="payment.refund", requested_payload={"amount": 0, "currency": "USD"}, config=cfg
    )
    assert zero.score == 0
    assert zero.reason_code == "FINANCIAL_AMOUNT_ZERO"

    missing_amt = score_financial_impact(
        action_type="payment.refund", requested_payload={"currency": "USD"}, config=cfg
    )
    assert missing_amt.reason_code == "FINANCIAL_AMOUNT_MISSING"
    assert missing_amt.score == missing_amt.max_score

    missing_curr = score_financial_impact(
        action_type="payment.refund", requested_payload={"amount": 50}, config=cfg
    )
    assert missing_curr.reason_code == "FINANCIAL_CURRENCY_MISSING"
    assert missing_curr.score > 0

    # Unsupported currency must NOT compare EUR against USD bands.
    unsupported = score_financial_impact(
        action_type="payment.refund",
        requested_payload={"amount": 1, "currency": "EUR"},
        config=cfg,
    )
    assert unsupported.reason_code == "FINANCIAL_CURRENCY_UNSUPPORTED"
    assert unsupported.score == 22

    # Configured USD bands.
    for amt, expected_score, expected_code in (
        (Decimal("99.99"), 5, "FINANCIAL_BAND_LOW"),
        (Decimal("100.00"), 15, "FINANCIAL_BAND_MEDIUM"),
        (Decimal("500.00"), 25, "FINANCIAL_BAND_HIGH"),
        (Decimal("2500.00"), 30, "FINANCIAL_BAND_CRITICAL"),
    ):
        band_res = score_financial_impact(
            action_type="payment.refund",
            requested_payload={"amount": amt, "currency": "USD"},
            config=cfg,
        )
        assert band_res.score == expected_score
        assert band_res.reason_code == expected_code


@pytest.mark.parametrize("bad_amt", [True, False, "50.00", float("nan"), float("inf")])
def test_financial_impact_rejects_invalid_amounts(bad_amt) -> None:
    cfg = RiskScoringConfig()
    with pytest.raises(ValueError):
        score_financial_impact(
            action_type="payment.refund",
            requested_payload={"amount": bad_amt, "currency": "USD"},
            config=cfg,
        )


# ---------------------------------------------------------------------------
# 3. Reversibility (max 15)
# ---------------------------------------------------------------------------


def test_reversibility_classifications_and_untrusted_metadata() -> None:
    cfg = RiskScoringConfig()
    for action_type, expected_score in (
        ("inventory.read", 0),
        ("inventory.reserve", 5),
        ("payment.refund", 10),
        ("payment.payout", 15),
    ):
        res = score_reversibility(action_type=action_type, config=cfg)
        assert res.score == expected_score

    # Naive "read" substring MUST NOT be assumed reversible.
    tricky = score_reversibility(action_type="thread.delete", config=cfg)
    assert tricky.category == "UNKNOWN"
    assert tricky.reason_code == "REVERSIBILITY_UNKNOWN"
    assert tricky.score == 12


# ---------------------------------------------------------------------------
# 4. Target criticality (max 10)
# ---------------------------------------------------------------------------


def test_target_criticality_exact_lookup_and_no_substring_match() -> None:
    cfg = RiskScoringConfig()
    assert score_target_criticality(requested_payload={"target": "orders"}, config=cfg).score == 2
    assert score_target_criticality(requested_payload={"target": "refunds"}, config=cfg).score == 6
    assert score_target_criticality(requested_payload={"target": "billing"}, config=cfg).score == 10
    # Similar-looking benign identifier must NOT substring-match "billing".
    benign = score_target_criticality(
        requested_payload={"target": "billing_notes", "target_criticality": "ORDINARY"},
        config=cfg,
    )
    assert benign.category == TargetCriticalityClass.UNKNOWN.value
    assert benign.score == 5

    missing = score_target_criticality(requested_payload={}, config=cfg)
    assert missing.category == TargetCriticalityClass.UNKNOWN.value
    assert missing.score == 5


# ---------------------------------------------------------------------------
# 5. Permission & policy posture (max 10)
# ---------------------------------------------------------------------------


def test_policy_posture_never_overrides_deny() -> None:
    cfg = RiskScoringConfig()
    allow = score_policy_posture(
        policy_result=_make_policy_result(PolicyEffect.ALLOW, risk_cap=49), config=cfg
    )
    assert allow.score == 0

    constrained = score_policy_posture(
        policy_result=_make_policy_result(PolicyEffect.ALLOW, risk_cap=30), config=cfg
    )
    assert constrained.score == 4
    assert constrained.reason_code == "POLICY_POSTURE_ALLOW_CONSTRAINED"

    approval = score_policy_posture(
        policy_result=_make_policy_result(PolicyEffect.REQUIRE_APPROVAL), config=cfg
    )
    assert approval.score == 10

    deny = score_policy_posture(
        policy_result=_make_policy_result(PolicyEffect.DENY, version=None), config=cfg
    )
    assert deny.score == 10
    assert deny.reason_code == "POLICY_POSTURE_DENY"

    missing = score_policy_posture(policy_result=None, config=cfg)
    assert missing.score == 10
    assert missing.reason_code == "POLICY_POSTURE_UNKNOWN"


# ---------------------------------------------------------------------------
# 6. Context completeness (max 10)
# ---------------------------------------------------------------------------


def test_context_completeness_ignores_irrelevant_extra_keys() -> None:
    cfg = RiskScoringConfig()
    policy = _make_policy_result(PolicyEffect.ALLOW)
    complete = score_context_completeness(
        action_type="payment.refund",
        description="Damaged shipment",
        agent_environment=AgentEnvironment.PRODUCTION,
        requested_payload={"target": "refunds", "amount": 50, "currency": "USD"},
        context={"ticket_id": "tkt_1"},
        policy_result=policy,
        config=cfg,
    )
    assert complete.score == 0
    assert complete.reason_code == "CONTEXT_COMPLETE"

    # Irrelevant junk keys must NOT satisfy recognized execution context.
    junk = score_context_completeness(
        action_type="payment.refund",
        description="Damaged shipment",
        agent_environment=AgentEnvironment.PRODUCTION,
        requested_payload={"target": "refunds", "amount": 50, "currency": "USD"},
        context={"unrelated_foo": "bar", "random_baz": 123},
        policy_result=policy,
        config=cfg,
    )
    assert junk.score == 4
    assert junk.reason_code == "CONTEXT_PARTIAL"

    sparse = score_context_completeness(
        action_type="payment.refund",
        description=None,
        agent_environment=None,
        requested_payload={},
        context={},
        policy_result=None,
        config=cfg,
    )
    assert sparse.score == 10
    assert sparse.reason_code == "CONTEXT_MISSING"


# ---------------------------------------------------------------------------
# 7. Boundaries, settings validation, determinism & leak prevention
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, RiskLevel.LOW),
        (24, RiskLevel.LOW),
        (25, RiskLevel.MEDIUM),
        (49, RiskLevel.MEDIUM),
        (50, RiskLevel.HIGH),
        (79, RiskLevel.HIGH),
        (80, RiskLevel.CRITICAL),
        (100, RiskLevel.CRITICAL),
    ],
)
def test_risk_level_exact_boundaries(score: int, expected: RiskLevel) -> None:
    assert classify_risk_level(score) is expected


@pytest.mark.parametrize("bad_score", [-1, 101, True])
def test_classify_risk_level_rejects_out_of_range(bad_score) -> None:
    with pytest.raises(ValueError):
        classify_risk_level(bad_score)


def test_invalid_settings_and_config_rejected() -> None:
    with pytest.raises(ValidationError, match="sum to 100"):
        Settings(
            _env_file=None,
            database_url=TEST_DB_URL,
            api_key_pepper=TEST_PEPPER,
            risk_weight_sensitivity=20,
        )
    with pytest.raises(ValidationError, match="0 < medium < high < critical <= 100"):
        Settings(
            _env_file=None,
            database_url=TEST_DB_URL,
            api_key_pepper=TEST_PEPPER,
            risk_medium_threshold=60,
            risk_high_threshold=50,
        )
    with pytest.raises(ValidationError, match="low_max < medium_max < high_max"):
        Settings(
            _env_file=None,
            database_url=TEST_DB_URL,
            api_key_pepper=TEST_PEPPER,
            risk_financial_band_low_max=Decimal("500"),
            risk_financial_band_medium_max=Decimal("500"),
        )
    with pytest.raises(ValueError, match="sum to 100"):
        RiskScoringConfig(weight_sensitivity=1)

    settings = Settings(_env_file=None, database_url=TEST_DB_URL, api_key_pepper=TEST_PEPPER)
    cfg = RiskScoringConfig.from_settings(settings)
    assert settings.default_max_auto_approve_risk == 49
    assert cfg.high_threshold == 50


def test_assess_risk_deterministic_sum_json_and_leak_free() -> None:
    secret_val = "SECRET_CUSTOMER_NOTE_XYZ_999"
    policy = _make_policy_result(PolicyEffect.REQUIRE_APPROVAL, version=3)

    res_1 = assess_risk(
        action_type="payment.refund",
        description=f"Refund for {secret_val}",
        requested_payload={
            "amount": 750,
            "currency": "USD",
            "target": "refunds",
            "note": secret_val,
        },
        context={"ticket_id": "tkt_42", "memo": secret_val},
        agent_environment=AgentEnvironment.PRODUCTION,
        policy_result=policy,
    )
    res_2 = assess_risk(
        action_type="payment.refund",
        description=f"Refund for {secret_val}",
        requested_payload={
            "amount": 750,
            "currency": "USD",
            "target": "refunds",
            "note": secret_val,
        },
        context={"ticket_id": "tkt_42", "memo": secret_val},
        agent_environment=AgentEnvironment.PRODUCTION,
        policy_result=policy,
    )

    assert res_1 == res_2
    assert len(res_1.factor_results) == 6
    assert res_1.total_score == sum(f.score for f in res_1.factor_results)
    assert res_1.evaluated_policy_version == 3
    assert res_1.maximum_score == 100
    assert all(0 <= f.score <= f.max_score for f in res_1.factor_results)

    serialized = json.dumps(res_1.to_factors_dict(), sort_keys=True)
    assert secret_val not in serialized
    assert secret_val not in res_1.explanation
    assert "750" not in serialized
