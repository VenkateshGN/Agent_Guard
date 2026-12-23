"""Pydantic v2 request and response schemas for the Human Approval Manager.

Security invariant:
- Response models never expose ``requested_payload``, ``context``, ``policy_snapshot``,
  policy rules, risk ``factors``, API keys, or reviewer credentials.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.enums import ActionState, ApprovalStatus, RiskLevel


def _has_control_chars(value: str) -> bool:
    """Return True if value contains ASCII control characters (< 0x20 or 0x7F)."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


class ApproveActionRequest(BaseModel):
    """Optional request body for approving a pending approval."""

    model_config = ConfigDict(extra="forbid")

    comment: str | None = Field(default=None, max_length=1000)

    @field_validator("comment", mode="before")
    @classmethod
    def validate_comment(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("comment must be a string.")
        if _has_control_chars(value):
            raise ValueError("comment must not contain control characters.")
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > 1000:
            raise ValueError("comment must not exceed 1000 characters.")
        return cleaned


class RejectActionRequest(BaseModel):
    """Required request body for rejecting a pending approval."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=3, max_length=1000)

    @field_validator("reason", mode="before")
    @classmethod
    def validate_reason(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("reason must be a string.")
        if _has_control_chars(value):
            raise ValueError("reason must not contain control characters.")
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("reason must be at least 3 non-whitespace characters.")
        if len(cleaned) > 1000:
            raise ValueError("reason must not exceed 1000 characters.")
        return cleaned


class PendingApprovalItem(BaseModel):
    """Safe projection of a PENDING approval returned to authenticated human reviewers."""

    approval_id: UUID
    action_id: UUID
    agent_id: UUID
    action_type: str
    action_name: str
    action_description: str | None = None
    action_status: ActionState
    risk_score: int | None = None
    risk_level: RiskLevel | None = None
    approval_status: ApprovalStatus
    approval_reason: str | None = None
    requested_at: datetime
    expires_at: datetime | None = None
    created_at: datetime
    correlation_id: str


class PendingApprovalListResponse(BaseModel):
    """Paginated list of active, non-expired PENDING approvals."""

    items: list[PendingApprovalItem]
    total: int
    limit: int
    offset: int


class ApprovalDecisionResponse(BaseModel):
    """Result of an approve or reject decision on an approval record."""

    approval_id: UUID
    action_id: UUID
    approval_status: ApprovalStatus
    action_status: ActionState
    approver_id: str | None = None
    reason: str | None = None
    comment: str | None = None
    requested_at: datetime
    decided_at: datetime | None = None
    expires_at: datetime | None = None
    correlation_id: str


class ExpireApprovalsResponse(BaseModel):
    """Summary returned by an explicit overdue-approval expiry sweep."""

    expired_count: int
    expired_approval_ids: list[UUID]
