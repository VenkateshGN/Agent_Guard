"""Strict allowlisted Pydantic v2 response schemas for /api/v1/dashboard endpoints.

Security invariants:
- Never exposes API keys, key hashes, key prefixes, API_KEY_PEPPER, reviewer keys,
  Authorization headers, caller/internal idempotency keys, claim tokens, DB URLs,
  raw payloads, contexts, policy rules, provider blobs, or raw exception messages.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
    RiskLevel,
)
from app.modules.diagnosis.schemas import (
    EvidenceItem,
    FailureCategory,
    FailureCertainty,
    FailureSeverity,
)


class PaginatedResponse[T](BaseModel):
    """Consistent SQL-paginated list response envelope."""

    items: list[T]
    total: int
    limit: int
    offset: int


class DashboardOverviewResponse(BaseModel):
    """Aggregate operational counts derived directly from PostgreSQL."""

    total_agents: int
    active_agents: int
    inactive_agents: int
    total_actions: int
    actions_awaiting_approval: int
    actions_approved: int
    actions_rejected: int
    actions_executing: int
    actions_escalated: int
    successful_executions: int
    failed_executions: int
    unknown_executions: int
    pending_recovery_decisions: int


class DashboardAgentItem(BaseModel):
    """Safe agent metadata (omits API key hashes, prefixes, and credentials)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    environment: AgentEnvironment
    status: AgentStatus
    created_at: datetime
    updated_at: datetime


class DashboardAgentStats(BaseModel):
    """Per-agent aggregate counts (logical records, never double-counting attempts)."""

    total_actions: int
    actions_awaiting_approval: int
    actions_escalated: int
    successful_executions: int
    failed_executions: int
    unknown_executions: int
    pending_recovery_decisions: int


class DashboardAgentDetailResponse(BaseModel):
    """Agent detail view with aggregate statistics."""

    agent: DashboardAgentItem
    stats: DashboardAgentStats


class DashboardActionItem(BaseModel):
    """Sanitized action list row (omits payloads, context, policy_snapshot, idempotency_key)."""

    id: UUID
    agent_id: UUID
    agent_name: str
    action_type: str
    name: str
    status: ActionState
    correlation_id: str
    created_at: datetime
    updated_at: datetime


class DashboardAuditRef(BaseModel):
    """Compact sanitized audit reference attached to detail views."""

    id: UUID
    event_type: str
    actor_type: AuditActorType
    actor_id: str | None = None
    created_at: datetime


class DashboardApprovalItem(BaseModel):
    """Sanitized human approval item."""

    id: UUID
    action_id: UUID
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime | None = None
    decided_at: datetime | None = None
    approver_id: str | None = None


class DashboardRiskSummary(BaseModel):
    """Safe risk summary without arbitrary raw metadata."""

    id: UUID
    risk_score: int
    risk_level: RiskLevel
    evaluated_policy_version: int | None = None
    created_at: datetime


class DashboardPolicySummary(BaseModel):
    """Safe policy decision summary extracted from persisted snapshot (omits rules)."""

    final_effect: str | None = None
    reason_code: str | None = None
    winning_policy_version: int | None = None
    evaluated_policy_count: int | None = None


class DashboardExecutionSummary(BaseModel):
    """Safe execution summary omitting idempotency_key, result, and raw error text."""

    id: UUID
    action_id: UUID
    agent_id: UUID
    status: ExecutionState
    attempt_count: int
    external_reference: str | None = None
    created_at: datetime
    completed_at: datetime | None = None
    verified_at: datetime | None = None


class DashboardActionDetailResponse(BaseModel):
    """Sanitized action detail view with evaluation, risk, approval, execution, and audits."""

    action: DashboardActionItem
    description: str | None = None
    evaluation_status: str
    policy: DashboardPolicySummary | None = None
    risk_assessment: DashboardRiskSummary | None = None
    approval: DashboardApprovalItem | None = None
    execution: DashboardExecutionSummary | None = None
    audit_events: list[DashboardAuditRef] = Field(default_factory=list)


class DashboardAttemptItem(BaseModel):
    """Sanitized execution attempt row (omits request/response metadata & error_message)."""

    id: UUID
    attempt_number: int
    status: ExecutionAttemptStatus
    error_type: str | None = None
    external_reference: str | None = None
    started_at: datetime
    completed_at: datetime | None = None


class DashboardRecoveryDecisionItem(BaseModel):
    """Sanitized recovery decision row (omits full details snapshot & internal tokens)."""

    id: UUID
    execution_id: UUID
    recovery_action: RecoveryAction
    status: RecoveryDecisionStatus
    reason: str
    decided_by: str | None = None
    created_at: datetime
    decided_at: datetime | None = None
    updated_at: datetime


class DashboardRecoveryDecisionDetailResponse(BaseModel):
    """Sanitized recovery decision detail view with safe allowlisted snapshot summary."""

    decision: DashboardRecoveryDecisionItem
    action_id: UUID
    diagnosis_category: str | None = None
    diagnosis_certainty: str | None = None
    risk_level: str | None = None
    is_financial: bool | None = None
    requires_human_approval: bool | None = None
    max_total_attempts: int | None = None
    current_attempt_count: int | None = None
    eligibility_reason_codes: list[str] = Field(default_factory=list)
    earliest_retry_at: datetime | None = None


class DashboardDiagnosisResponse(BaseModel):
    """Sanitized diagnosis view for dashboard administrators."""

    execution_id: UUID
    action_id: UUID
    category: FailureCategory
    severity: FailureSeverity
    certainty: FailureCertainty
    may_have_executed: bool
    summary: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    suggested_next_step: str
    latest_attempt_number: int | None = None
    diagnosed_at: datetime


class DashboardExecutionDetailResponse(BaseModel):
    """Sanitized execution detail view."""

    execution: DashboardExecutionSummary
    verification_status: str
    attempts: list[DashboardAttemptItem] = Field(default_factory=list)
    diagnosis: DashboardDiagnosisResponse | None = None
    recovery_decisions: list[DashboardRecoveryDecisionItem] = Field(default_factory=list)
    audit_events: list[DashboardAuditRef] = Field(default_factory=list)


class DashboardAuditEventItem(BaseModel):
    """Sanitized append-only audit event item."""

    id: UUID
    event_type: str
    actor_type: AuditActorType
    actor_id: str | None = None
    action_id: UUID | None = None
    execution_id: UUID | None = None
    created_at: datetime
    event_data: dict[str, Any] = Field(default_factory=dict)
