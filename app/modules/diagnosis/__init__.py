"""Failure Diagnosis Engine module (Week 5 Step 5C — read-only, deterministic)."""

from app.modules.diagnosis.analyzer import FailureCauseAnalyzer
from app.modules.diagnosis.classifier import (
    AMBIGUOUS_CONNECTION_ERROR_TYPES,
    AMBIGUOUS_PROVIDER_ERROR_TYPES,
    AMBIGUOUS_TIMEOUT_ERROR_TYPES,
    CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES,
    FailureClassifier,
)
from app.modules.diagnosis.evidence import FailureEvidenceCollector
from app.modules.diagnosis.schemas import (
    DiagnosisResult,
    EvidenceItem,
    FailureAnalysis,
    FailureCategory,
    FailureCertainty,
    FailureClassification,
    FailureSeverity,
    SanitizedFailureEvidence,
)
from app.modules.diagnosis.service import FailureDiagnosisService

__all__ = [
    "AMBIGUOUS_CONNECTION_ERROR_TYPES",
    "AMBIGUOUS_PROVIDER_ERROR_TYPES",
    "AMBIGUOUS_TIMEOUT_ERROR_TYPES",
    "CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES",
    "DiagnosisResult",
    "EvidenceItem",
    "FailureAnalysis",
    "FailureCategory",
    "FailureCauseAnalyzer",
    "FailureCertainty",
    "FailureClassification",
    "FailureClassifier",
    "FailureDiagnosisService",
    "FailureEvidenceCollector",
    "FailureSeverity",
    "SanitizedFailureEvidence",
]
