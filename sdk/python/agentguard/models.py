"""Lightweight Pydantic v2 models mirroring AgentGuard's existing REST API contracts."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class _SDKModel(BaseModel):
    model_config = ConfigDict(extra="ignore")


class APIKeySummary(_SDKModel):
    id: UUID
    name: str
    key_prefix: str
    expires_at: datetime | None = None
    last_used_at: datetime | None = None


class AgentIdentity(_SDKModel):
    id: UUID
    name: str
    description: str | None = None
    environment: str
    status: str
    api_key: APIKeySummary
    created_at: datetime


class Action(_SDKModel):
    id: UUID
    agent_id: UUID
    action_type: str
    name: str
    description: str | None = None
    requested_payload: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str
    status: str
    correlation_id: str
    idempotent_replay: bool = False
    created_at: datetime
    updated_at: datetime


class ActionDetail(_SDKModel):
    id: UUID
    agent_id: UUID
    action_type: str
    name: str
    description: str | None = None
    requested_payload: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str
    status: str
    correlation_id: str
    created_at: datetime
    updated_at: datetime


class ActionSummary(_SDKModel):
    id: UUID
    agent_id: UUID
    action_type: str
    name: str
    status: str
    idempotency_key: str
    correlation_id: str
    created_at: datetime
    updated_at: datetime


class ActionList(_SDKModel):
    items: list[ActionSummary] = Field(default_factory=list)
    total: int
    limit: int
    offset: int


class SafetyFinding(_SDKModel):
    code: str
    path: str


class SafetySummary(_SDKModel):
    passed: bool
    reason_codes: list[str] = Field(default_factory=list)
    findings: list[SafetyFinding] = Field(default_factory=list)


class PolicySummary(_SDKModel):
    decision: str
    reason_code: str
    evaluated_policy_count: int
    evaluated_policy_version: int | None = None


class RiskAssessmentSummary(_SDKModel):
    id: UUID
    risk_score: int
    risk_level: str
    reason: str
    evaluated_policy_version: int | None = None
    created_at: datetime


class ApprovalSummary(_SDKModel):
    id: UUID
    status: str
    expires_at: datetime | None = None
    reason: str | None = None
    requested_at: datetime


class Evaluation(_SDKModel):
    action_id: UUID
    agent_id: UUID
    status: str
    correlation_id: str
    idempotent_replay: bool = False
    safety: SafetySummary | None = None
    policy: PolicySummary | None = None
    risk_assessment: RiskAssessmentSummary | None = None
    approval: ApprovalSummary | None = None


class RiskAssessmentHistoryItem(_SDKModel):
    id: UUID
    action_id: UUID
    risk_score: int
    risk_level: str
    reason: str
    factors: dict[str, Any] = Field(default_factory=dict)
    evaluated_policy_version: int | None = None
    created_at: datetime


class RiskAssessmentList(_SDKModel):
    action_id: UUID
    items: list[RiskAssessmentHistoryItem] = Field(default_factory=list)


class Execution(_SDKModel):
    id: UUID
    action_id: UUID
    status: str
    external_reference: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    verified_at: datetime | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    error: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str
    idempotent_replay: bool = False
    created_at: datetime
    updated_at: datetime


class ExecutionAttempt(_SDKModel):
    id: UUID
    execution_id: UUID
    attempt_number: int
    status: str
    started_at: datetime
    completed_at: datetime | None = None
    request_metadata: dict[str, Any] = Field(default_factory=dict)
    response_metadata: dict[str, Any] = Field(default_factory=dict)
    error_type: str | None = None
    error_message: str | None = None
    external_reference: str | None = None
    created_at: datetime


class ExecutionAttemptList(_SDKModel):
    action_id: UUID
    execution_id: UUID
    items: list[ExecutionAttempt] = Field(default_factory=list)


class ExecutionList(_SDKModel):
    items: list[Execution] = Field(default_factory=list)
    total: int
    limit: int
    offset: int


class EvidenceItem(_SDKModel):
    source: str
    code: str
    detail: str


class Diagnosis(_SDKModel):
    execution_id: UUID
    action_id: UUID
    category: str
    severity: str
    certainty: str
    summary: str
    evidence: list[EvidenceItem] = Field(default_factory=list)
    may_have_executed: bool
    latest_attempt_number: int | None = None
    diagnosed_at: datetime


class RecoveryDecision(_SDKModel):
    id: UUID
    execution_id: UUID
    action_id: UUID
    execution_attempt_id: UUID | None = None
    recovery_action: str
    status: str
    reason: str
    decided_by: str | None = None
    decided_at: datetime | None = None
    reason_codes: list[str] = Field(default_factory=list)
    earliest_retry_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class RecoveryDecisionList(_SDKModel):
    execution_id: UUID
    action_id: UUID
    items: list[RecoveryDecision] = Field(default_factory=list)
