"""Pydantic v2 response schemas for Execution Controller endpoints.

Security invariants:
- Never expose internal provider ``executions.idempotency_key``.
- Never expose ``requested_payload``, ``context``, ``policy_snapshot``, rules, or credentials.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.core.enums import ActionState, ExecutionAttemptStatus, ExecutionState
from app.modules.execution.adapters.base import (
    ReconciliationOutcome,
    VerificationOutcome,
    VerificationReasonCode,
)


class ExecutionResponse(BaseModel):
    """Agent-facing representation of a single logical Execution."""

    id: UUID
    action_id: UUID
    status: ExecutionState
    external_reference: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    verified_at: datetime | None = None
    result: dict[str, Any]
    error: dict[str, Any]
    correlation_id: str
    idempotent_replay: bool = False
    created_at: datetime
    updated_at: datetime


class ExecutionAttemptResponse(BaseModel):
    """Immutable record of a single execution attempt belonging to an Execution."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    execution_id: UUID
    attempt_number: int
    status: ExecutionAttemptStatus
    started_at: datetime
    completed_at: datetime | None = None
    request_metadata: dict[str, Any]
    response_metadata: dict[str, Any]
    error_type: str | None = None
    error_message: str | None = None
    external_reference: str | None = None
    created_at: datetime


class ExecutionAttemptListResponse(BaseModel):
    """Ordered history of ExecutionAttempts for an owning agent's action."""

    action_id: UUID
    execution_id: UUID
    items: list[ExecutionAttemptResponse]


class ExecutionListResponse(BaseModel):
    """Paginated list of logical Executions owned by the authenticated agent."""

    items: list[ExecutionResponse]
    total: int
    limit: int
    offset: int


class VerificationDiscrepancyItem(BaseModel):
    """Safe validated discrepancy entry (never includes adapter safe_summary or raw values)."""

    field_name: str
    reason_code: VerificationReasonCode


class VerificationResponse(BaseModel):
    """Operator response returned by POST /api/v1/executions/{execution_id}/verify."""

    execution_id: UUID
    action_id: UUID
    outcome: VerificationOutcome
    execution_status: ExecutionState
    action_status: ActionState
    verified_at: datetime | None = None
    discrepancies: list[VerificationDiscrepancyItem] = []


class ReconciliationResponse(BaseModel):
    """Operator response returned by POST /api/v1/executions/{execution_id}/reconcile."""

    execution_id: UUID
    action_id: UUID
    outcome: ReconciliationOutcome
    execution_status: ExecutionState
    action_status: ActionState


class StaleSweepResponse(BaseModel):
    """Operator response returned by POST /api/v1/executions/sweep-stale."""

    marked_unknown_count: int
    execution_ids: list[UUID]


class ReconcileSweepResponse(BaseModel):
    """Operator response returned by POST /api/v1/executions/reconcile-unknown."""

    processed_count: int
    results: list[ReconciliationResponse]
