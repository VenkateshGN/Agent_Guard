"""Pydantic v2 response schemas for Evaluation Orchestrator endpoints.

Never expose raw policy_snapshot JSONB, policy rules, requested_payload, or secrets.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.core.enums import ActionState, ApprovalStatus, RiskLevel


class SafetyFindingSummary(BaseModel):
    """Safe safety finding summary containing only stable code and field path."""

    code: str
    path: str


class SafetySummaryResponse(BaseModel):
    """Outcome summary of the universal Action Safety Engine."""

    passed: bool
    reason_codes: list[str]
    findings: list[SafetyFindingSummary]


class PolicySummaryResponse(BaseModel):
    """Safe summary of Policy Evaluation Engine outcome (never exposes raw rules)."""

    decision: str
    reason_code: str
    evaluated_policy_count: int
    evaluated_policy_version: int | None = None


class RiskAssessmentSummaryResponse(BaseModel):
    """Summary of the latest deterministic RiskAssessment persisted for an action."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    risk_score: int
    risk_level: RiskLevel
    reason: str
    evaluated_policy_version: int | None = None
    created_at: datetime


class ApprovalSummaryResponse(BaseModel):
    """Summary of the latest Approval record associated with an action."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    status: ApprovalStatus
    expires_at: datetime | None = None
    reason: str | None = None
    requested_at: datetime


class EvaluationResponse(BaseModel):
    """Response returned by POST /evaluate and GET /evaluation."""

    action_id: UUID
    agent_id: UUID
    status: ActionState
    correlation_id: str
    idempotent_replay: bool = False
    safety: SafetySummaryResponse | None = None
    policy: PolicySummaryResponse | None = None
    risk_assessment: RiskAssessmentSummaryResponse | None = None
    approval: ApprovalSummaryResponse | None = None


class RiskAssessmentHistoryItem(BaseModel):
    """Historical RiskAssessment item returned by GET /risk-assessments."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    action_id: UUID
    risk_score: int
    risk_level: RiskLevel
    reason: str
    factors: dict[str, Any]
    evaluated_policy_version: int | None = None
    created_at: datetime


class RiskAssessmentListResponse(BaseModel):
    """Historical risk assessments for an action owned by the authenticated agent."""

    action_id: UUID
    items: list[RiskAssessmentHistoryItem]
