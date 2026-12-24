"""Structured Pydantic v2 result models for LangGraph protected-tool calls."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ProtectedToolOutcome(StrEnum):
    """Closed outcome returned by ProtectedTool after consulting AgentGuard."""

    EXECUTED = "EXECUTED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    DENIED = "DENIED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    ERROR = "ERROR"


class ProtectedToolResult(BaseModel):
    """Structured result exposed to LangGraph nodes (never contains credentials)."""

    model_config = ConfigDict(frozen=True)

    tool_name: str
    action_type: str
    idempotency_key: str
    outcome: ProtectedToolOutcome
    action_id: str | None = None
    execution_id: str | None = None
    correlation_id: str | None = None
    idempotent_replay: bool = False
    policy_decision: str | None = None
    risk_level: str | None = None
    approval_required: bool = False
    approval_id: str | None = None
    approval_status: str | None = None
    execution_status: str | None = None
    result: dict[str, Any] = Field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
