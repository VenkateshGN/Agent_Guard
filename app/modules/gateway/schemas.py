"""Pydantic v2 request/response schemas and strict JSON validation for the Gateway."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.config import get_settings
from app.core.enums import ActionState, AgentEnvironment, AgentStatus

ACTION_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9._-]*$")
CORRELATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]+$")
MAX_JSON_DEPTH = 32


def validate_correlation_id(value: str) -> str:
    """Validate an optional caller-supplied X-Correlation-ID header value."""
    cleaned = value.strip()
    if not (1 <= len(cleaned) <= 128) or not CORRELATION_ID_PATTERN.fullmatch(cleaned):
        raise ValueError("X-Correlation-ID must be 1-128 characters matching ^[A-Za-z0-9._:-]+$.")
    return cleaned


def validate_idempotency_key(value: str | None) -> str:
    """Validate the required Idempotency-Key header value."""
    if value is None:
        raise ValueError("Idempotency-Key header is required.")
    cleaned = value.strip()
    if not (1 <= len(cleaned) <= 255):
        raise ValueError("Idempotency-Key must be between 1 and 255 non-whitespace characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Idempotency-Key must not contain control characters.")
    return cleaned


def _assert_finite_json(value: Any, *, _depth: int = 0) -> None:
    """Reject non-finite floats and excessively deep nesting incompatible with safe JSONB use."""
    if _depth > MAX_JSON_DEPTH:
        raise ValueError(f"JSON nesting depth exceeds maximum allowed depth ({MAX_JSON_DEPTH}).")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite JSON numbers (NaN, Infinity) are not allowed.")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("JSON object keys must be strings.")
            _assert_finite_json(v, _depth=_depth + 1)
    elif isinstance(value, list):
        for item in value:
            _assert_finite_json(item, _depth=_depth + 1)


def _validate_json_object_bytes(
    value: dict[str, Any], *, max_bytes: int, label: str
) -> dict[str, Any]:
    """Validate JSON finiteness and exact UTF-8 serialized byte length."""
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object.")
    _assert_finite_json(value)
    try:
        serialized = json.dumps(
            value,
            allow_nan=False,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must contain only valid finite JSON values.") from exc

    if len(serialized) > max_bytes:
        raise ValueError(
            f"{label} serialized size ({len(serialized)} bytes) exceeds limit ({max_bytes} bytes)."
        )
    return value


class APIKeySummary(BaseModel):
    """Safe public metadata describing the authenticated agent's API key."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    key_prefix: str
    expires_at: datetime | None = None
    last_used_at: datetime | None = None


class AgentIdentityResponse(BaseModel):
    """Public identity returned by GET /api/v1/agents/me (never exposes secrets or hashes)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str | None = None
    environment: AgentEnvironment
    status: AgentStatus
    api_key: APIKeySummary
    created_at: datetime


class ActionSubmitRequest(BaseModel):
    """Validated request body for POST /api/v1/actions."""

    model_config = ConfigDict(extra="forbid")

    action_type: str = Field(..., min_length=1, max_length=120)
    name: str = Field(..., min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=2000)
    requested_payload: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)

    @field_validator("action_type")
    @classmethod
    def check_action_type(cls, value: str) -> str:
        cleaned = value.strip()
        if not (1 <= len(cleaned) <= 120) or not ACTION_TYPE_PATTERN.fullmatch(cleaned):
            raise ValueError("action_type must be 1-120 characters matching ^[a-z][a-z0-9._-]*$.")
        return cleaned

    @field_validator("name")
    @classmethod
    def check_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must not be blank.")
        return cleaned

    @field_validator("description")
    @classmethod
    def check_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip()

    @field_validator("requested_payload")
    @classmethod
    def check_requested_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        max_bytes = get_settings().action_payload_max_bytes
        return _validate_json_object_bytes(
            value,
            max_bytes=max_bytes,
            label="requested_payload",
        )

    @field_validator("context")
    @classmethod
    def check_context(cls, value: dict[str, Any]) -> dict[str, Any]:
        max_bytes = get_settings().action_context_max_bytes
        return _validate_json_object_bytes(
            value,
            max_bytes=max_bytes,
            label="context",
        )


class ActionResponse(BaseModel):
    """Response returned by POST /api/v1/actions (never exposes internal policy_snapshot)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    agent_id: UUID
    action_type: str
    name: str
    description: str | None = None
    requested_payload: dict[str, Any]
    context: dict[str, Any]
    idempotency_key: str
    status: ActionState
    correlation_id: str
    idempotent_replay: bool = False
    created_at: datetime
    updated_at: datetime


class ActionDetailResponse(BaseModel):
    """Detailed view returned by GET /api/v1/actions/{action_id} for the owning agent."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    agent_id: UUID
    action_type: str
    name: str
    description: str | None = None
    requested_payload: dict[str, Any]
    context: dict[str, Any]
    idempotency_key: str
    status: ActionState
    correlation_id: str
    created_at: datetime
    updated_at: datetime


class ActionSummaryResponse(BaseModel):
    """Compact item returned in paginated GET /api/v1/actions responses."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    agent_id: UUID
    action_type: str
    name: str
    status: ActionState
    idempotency_key: str
    correlation_id: str
    created_at: datetime
    updated_at: datetime


class ActionListResponse(BaseModel):
    """Paginated list of actions owned by the authenticated agent."""

    items: list[ActionSummaryResponse]
    total: int
    limit: int
    offset: int
