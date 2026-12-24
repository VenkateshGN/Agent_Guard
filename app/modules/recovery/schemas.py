"""Pydantic v2 schemas and closed enums for Week 5 Step 5D Recovery Policy Evaluator.

Read-only authorization boundary: these schemas never authorize execution directly
and never expose secrets, raw payloads, internal idempotency keys, claim tokens,
or full policy snapshots.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.enums import (
    ActionState,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.modules.diagnosis.schemas import FailureCategory, FailureCertainty
from app.modules.execution.adapters.base import ReconciliationOutcome

# Reuse the existing RecoveryAction enum directly (zero duplicate enums).
RecoveryStrategy = RecoveryAction


class RecoveryEligibility(StrEnum):
    """Closed outcome produced by RecoveryPolicyEvaluator."""

    AUTO_APPROVE_ELIGIBLE = "AUTO_APPROVE_ELIGIBLE"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"
    INELIGIBLE = "INELIGIBLE"


class PolicyAuthorizationStatus(StrEnum):
    """Result of validating the persisted historical ActionRequest.policy_snapshot."""

    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"
    INVALID = "INVALID"


class EligibilityReason(BaseModel):
    """Machine-readable reason code paired with a concise safe explanation."""

    model_config = ConfigDict(frozen=True)

    code: str
    message: str


class AdapterCapabilityAssessment(BaseModel):
    """Snapshot of explicit AdapterCapabilities flags evaluated for a strategy."""

    model_config = ConfigDict(frozen=True)

    adapter_registered: bool
    supports_outcome_lookup: bool = False
    supports_authoritative_absence: bool = False
    supports_retry_after_absent: bool = False
    supports_retry_after_failed: bool = False
    supports_outcome_verification: bool = False
    supports_compensation: bool = False
    required_capabilities_satisfied: bool = False


class RecoveryEligibilityResult(BaseModel):
    """Structured read-only result emitted by RecoveryPolicyEvaluator."""

    execution_id: UUID
    action_id: UUID
    proposed_recovery_action: RecoveryAction
    eligibility: RecoveryEligibility
    automatic_approval_eligible: bool
    human_approval_required: bool
    policy_authorization: PolicyAuthorizationStatus
    policy_effect: PolicyEffect | None = None
    risk_level: RiskLevel | None = None
    financial_action: bool
    diagnosis_category: FailureCategory
    diagnosis_certainty: FailureCertainty
    adapter_capabilities: AdapterCapabilityAssessment
    attempt_count: int | None = None
    max_retry_attempts: int | None = None
    reasons: list[EligibilityReason] = Field(default_factory=list)
    evaluated_at: datetime


class CreateRecoveryDecisionRequest(BaseModel):
    """Optional request body for POST /api/v1/executions/{execution_id}/recovery-decisions.

    ``extra="forbid"`` rejects any caller attempt to inject forged diagnosis, risk scores,
    policy effects, or statuses.
    """

    model_config = ConfigDict(extra="forbid")

    recovery_action: RecoveryAction | None = None


class RecoveryDecisionActionRequest(BaseModel):
    """Optional sanitized comment for approve/deny/cancel endpoints."""

    model_config = ConfigDict(extra="forbid")

    comment: str | None = Field(default=None, max_length=500)


class RecoveryDecisionResponse(BaseModel):
    """Sanitized representation of a RecoveryDecision (omits full details snapshot & secrets)."""

    id: UUID
    execution_id: UUID
    action_id: UUID
    execution_attempt_id: UUID | None = None
    recovery_action: RecoveryAction
    status: RecoveryDecisionStatus
    reason: str
    decided_by: str | None = None
    decided_at: datetime | None = None
    reason_codes: list[str] = Field(default_factory=list)
    earliest_retry_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class RecoveryDecisionListResponse(BaseModel):
    """List of sanitized RecoveryDecisions for one execution."""

    execution_id: UUID
    action_id: UUID
    items: list[RecoveryDecisionResponse]


class RecoveryExecutionResponse(BaseModel):
    """Response returned by POST /api/v1/recovery-decisions/{decision_id}/execute."""

    decision: RecoveryDecisionResponse
    execution_status: ExecutionState
    action_status: ActionState
    attempt_number: int | None = None
    reconciliation_outcome: ReconciliationOutcome | None = None
    outcome_status: str
