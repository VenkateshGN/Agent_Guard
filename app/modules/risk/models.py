"""Data models and validated scoring configuration for the Risk Assessment Engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from app.core.enums import RiskLevel

if TYPE_CHECKING:
    from app.core.config import Settings

SCORING_VERSION = "rule-v1"
_CURRENCY_PATTERN = re.compile(r"^[A-Z]{3}$")


class ReversibilityClass(StrEnum):
    """Deterministic reversibility classification for an action."""

    FULLY_REVERSIBLE = "FULLY_REVERSIBLE"
    COMPENSATABLE = "COMPENSATABLE"
    PARTIALLY_REVERSIBLE = "PARTIALLY_REVERSIBLE"
    IRREVERSIBLE = "IRREVERSIBLE"
    UNKNOWN = "UNKNOWN"


class TargetCriticalityClass(StrEnum):
    """Deterministic criticality classification for a target business resource."""

    ORDINARY = "ORDINARY"
    SENSITIVE = "SENSITIVE"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


DEFAULT_TARGET_CLASSIFICATIONS: dict[str, TargetCriticalityClass] = {
    "orders": TargetCriticalityClass.ORDINARY,
    "tickets": TargetCriticalityClass.ORDINARY,
    "catalog": TargetCriticalityClass.ORDINARY,
    "customers": TargetCriticalityClass.SENSITIVE,
    "inventory": TargetCriticalityClass.SENSITIVE,
    "refunds": TargetCriticalityClass.SENSITIVE,
    "billing": TargetCriticalityClass.CRITICAL,
    "ledger": TargetCriticalityClass.CRITICAL,
    "production_ledger": TargetCriticalityClass.CRITICAL,
    "payments": TargetCriticalityClass.CRITICAL,
    "iam": TargetCriticalityClass.CRITICAL,
    "auth": TargetCriticalityClass.CRITICAL,
}


@dataclass(frozen=True, slots=True)
class RiskFactorResult:
    """Immutable, leak-free explanation for one scored risk factor."""

    factor_name: str
    category: str
    score: int
    max_score: int
    reason_code: str
    explanation: str

    def __post_init__(self) -> None:
        if self.max_score < 0:
            raise ValueError(f"{self.factor_name}: max_score must be non-negative.")
        if not (0 <= self.score <= self.max_score):
            raise ValueError(
                f"{self.factor_name}: score {self.score} outside [0, {self.max_score}]."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a deterministic JSON-serializable dictionary."""
        return {
            "factor_name": self.factor_name,
            "category": self.category,
            "score": self.score,
            "max_score": self.max_score,
            "reason_code": self.reason_code,
            "explanation": self.explanation,
        }


@dataclass(frozen=True, slots=True)
class RiskScoringConfig:
    """Validated immutable configuration driving deterministic risk scoring."""

    medium_threshold: int = 25
    high_threshold: int = 50
    critical_threshold: int = 80
    weight_sensitivity: int = 25
    weight_financial: int = 30
    weight_reversibility: int = 15
    weight_target_criticality: int = 10
    weight_policy_posture: int = 10
    weight_context_completeness: int = 10
    financial_base_currency: str = "USD"
    financial_band_low_max: Decimal = Decimal("100")
    financial_band_medium_max: Decimal = Decimal("500")
    financial_band_high_max: Decimal = Decimal("2500")
    target_classifications: dict[str, TargetCriticalityClass] = field(
        default_factory=lambda: dict(DEFAULT_TARGET_CLASSIFICATIONS)
    )

    def __post_init__(self) -> None:
        if not (0 < self.medium_threshold < self.high_threshold < self.critical_threshold <= 100):
            raise ValueError("Risk thresholds must satisfy 0 < medium < high < critical <= 100.")
        weights = (
            self.weight_sensitivity,
            self.weight_financial,
            self.weight_reversibility,
            self.weight_target_criticality,
            self.weight_policy_posture,
            self.weight_context_completeness,
        )
        if any(w < 0 for w in weights):
            raise ValueError("Risk factor weights must be non-negative.")
        if sum(weights) != 100:
            raise ValueError(f"Risk factor weights must sum to 100 (got {sum(weights)}).")
        if not _CURRENCY_PATTERN.fullmatch(self.financial_base_currency):
            raise ValueError("financial_base_currency must be an uppercase 3-letter ISO code.")
        for band in (
            self.financial_band_low_max,
            self.financial_band_medium_max,
            self.financial_band_high_max,
        ):
            if not isinstance(band, Decimal) or not band.is_finite() or band < 0:
                raise ValueError("Financial risk bands must be finite non-negative Decimals.")
        if not (
            self.financial_band_low_max
            < self.financial_band_medium_max
            < self.financial_band_high_max
        ):
            raise ValueError("Financial risk bands must satisfy low_max < medium_max < high_max.")

    @classmethod
    def from_settings(cls, settings: Settings) -> RiskScoringConfig:
        """Build a RiskScoringConfig from validated application Settings."""
        return cls(
            medium_threshold=settings.risk_medium_threshold,
            high_threshold=settings.risk_high_threshold,
            critical_threshold=settings.risk_critical_threshold,
            weight_sensitivity=settings.risk_weight_sensitivity,
            weight_financial=settings.risk_weight_financial,
            weight_reversibility=settings.risk_weight_reversibility,
            weight_target_criticality=settings.risk_weight_target_criticality,
            weight_policy_posture=settings.risk_weight_policy_posture,
            weight_context_completeness=settings.risk_weight_context_completeness,
            financial_base_currency=settings.risk_financial_base_currency,
            financial_band_low_max=settings.risk_financial_band_low_max,
            financial_band_medium_max=settings.risk_financial_band_medium_max,
            financial_band_high_max=settings.risk_financial_band_high_max,
        )


@dataclass(frozen=True, slots=True)
class RiskAssessmentResult:
    """Structured deterministic risk evaluation suitable for RiskAssessment persistence."""

    total_score: int
    risk_level: RiskLevel
    factor_results: tuple[RiskFactorResult, ...]
    maximum_score: int
    reason_codes: tuple[str, ...]
    explanation: str
    scoring_version: str
    evaluated_policy_version: int | None = None

    def __post_init__(self) -> None:
        if not (0 <= self.total_score <= 100):
            raise ValueError(f"total_score must be within [0, 100] (got {self.total_score}).")
        factor_sum = sum(factor.score for factor in self.factor_results)
        if factor_sum != self.total_score:
            raise ValueError(
                f"total_score ({self.total_score}) must equal sum of factor scores ({factor_sum})."
            )

    def to_factors_dict(self) -> dict[str, Any]:
        """Serialize into deterministic JSONB matching RiskAssessment.factors."""
        return {
            "scoring_version": self.scoring_version,
            "total_score": self.total_score,
            "maximum_score": self.maximum_score,
            "risk_level": self.risk_level.value,
            "evaluated_policy_version": self.evaluated_policy_version,
            "reason_codes": list(self.reason_codes),
            "factors": [factor.to_dict() for factor in self.factor_results],
        }
