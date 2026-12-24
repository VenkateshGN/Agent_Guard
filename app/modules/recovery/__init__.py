"""Recovery Policy Evaluator module (Week 5 Step 5D — read-only authorization boundary)."""

from app.modules.recovery.eligibility import StrategyEvaluation, evaluate_strategy_eligibility
from app.modules.recovery.policy_evaluator import RecoveryPolicyEvaluator
from app.modules.recovery.repository import RecoveryDecisionRepository
from app.modules.recovery.schemas import (
    AdapterCapabilityAssessment,
    CreateRecoveryDecisionRequest,
    EligibilityReason,
    PolicyAuthorizationStatus,
    RecoveryDecisionActionRequest,
    RecoveryDecisionListResponse,
    RecoveryDecisionResponse,
    RecoveryEligibility,
    RecoveryEligibilityResult,
    RecoveryExecutionResponse,
    RecoveryStrategy,
)
from app.modules.recovery.service import RecoveryDecisionService
from app.modules.recovery.snapshots import (
    ELIGIBILITY_SNAPSHOT_VERSION,
    build_eligibility_snapshot,
    select_proposed_recovery_action,
    validate_eligibility_snapshot,
)
from app.modules.recovery.strategies import (
    FINANCIAL_ACTION_NAMESPACES,
    is_financial_action,
    validate_policy_snapshot,
    validate_risk_assessment,
)

__all__ = [
    "ELIGIBILITY_SNAPSHOT_VERSION",
    "FINANCIAL_ACTION_NAMESPACES",
    "AdapterCapabilityAssessment",
    "CreateRecoveryDecisionRequest",
    "EligibilityReason",
    "PolicyAuthorizationStatus",
    "RecoveryDecisionActionRequest",
    "RecoveryDecisionListResponse",
    "RecoveryDecisionRepository",
    "RecoveryDecisionResponse",
    "RecoveryDecisionService",
    "RecoveryEligibility",
    "RecoveryEligibilityResult",
    "RecoveryExecutionResponse",
    "RecoveryPolicyEvaluator",
    "RecoveryStrategy",
    "StrategyEvaluation",
    "build_eligibility_snapshot",
    "evaluate_strategy_eligibility",
    "is_financial_action",
    "select_proposed_recovery_action",
    "validate_eligibility_snapshot",
    "validate_policy_snapshot",
    "validate_risk_assessment",
]
