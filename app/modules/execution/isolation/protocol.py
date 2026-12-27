"""Strict versioned JSON protocol for isolated execution adapter subprocesses.

Security invariants:
- Explicit protocol version (``1.0``).
- Strict Pydantic v2 schemas (``extra="forbid"``).
- JSON-only values (NO pickle or arbitrary Python object deserialization).
- Bounded serialized request and response byte limits.
- Validates adapter name and operation allowlist.
- Never echoes secrets, payloads, or internal idempotency keys in error messages or repr.
"""

from __future__ import annotations

import json
import re
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.modules.execution.adapters.base import AdapterOutcome, AdapterResult, ExecutionCommand
from app.modules.execution.isolation.exceptions import ProtocolValidationError

PROTOCOL_VERSION = "1.0"
SUPPORTED_OPERATIONS: frozenset[str] = frozenset({"execute"})
MAX_JSON_DEPTH = 32  # Must match app.modules.gateway.schemas.MAX_JSON_DEPTH.
_ADAPTER_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_CORRELATION_ID_PATTERN = re.compile(r"^[a-zA-Z0-9._:/-]{1,128}$")
_ACTION_TYPE_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,119}$")


def _ensure_json_compatible(value: Any, *, depth: int = 0) -> None:
    """Reject non-JSON-native values (defends against unexpected Python objects)."""
    if depth > MAX_JSON_DEPTH:
        raise ProtocolValidationError("Protocol payload nesting depth exceeded.")
    if value is None or isinstance(value, (bool, int, float, str)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            raise ProtocolValidationError("Non-finite float values are not permitted in IPC.")
        return
    if isinstance(value, list):
        for item in value:
            _ensure_json_compatible(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProtocolValidationError("Protocol object keys must be strings.")
            _ensure_json_compatible(item, depth=depth + 1)
        return
    raise ProtocolValidationError("Protocol payload contains non-JSON-compatible values.")


class SubprocessExecutionRequest(BaseModel):
    """Validated JSON request sent over stdin to the isolated worker subprocess."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: str = Field(default=PROTOCOL_VERSION)
    operation: str = Field(default="execute")
    adapter_name: str
    execution_id: UUID
    attempt_id: UUID
    attempt_number: int = Field(..., ge=1)
    action_id: UUID
    agent_id: UUID
    agent_environment: str = Field(..., min_length=1, max_length=32)
    action_type: str
    payload: dict[str, Any] = Field(default_factory=dict, repr=False)
    context: dict[str, Any] = Field(default_factory=dict, repr=False)
    idempotency_key: str = Field(..., min_length=1, max_length=255, repr=False)
    correlation_id: str
    timeout_seconds: float = Field(..., gt=0.0, le=120.0)

    def validate_protocol_invariants(self) -> None:
        if self.protocol_version != PROTOCOL_VERSION:
            raise ProtocolValidationError("Unsupported IPC protocol version.")
        if self.operation not in SUPPORTED_OPERATIONS:
            raise ProtocolValidationError("Unsupported IPC operation.")
        if not _ADAPTER_NAME_PATTERN.fullmatch(self.adapter_name):
            raise ProtocolValidationError("Invalid adapter name format.")
        if not _ACTION_TYPE_PATTERN.fullmatch(self.action_type):
            raise ProtocolValidationError("Invalid action_type format.")
        if not _CORRELATION_ID_PATTERN.fullmatch(self.correlation_id):
            raise ProtocolValidationError("Invalid correlation_id format.")
        _ensure_json_compatible(self.payload)
        _ensure_json_compatible(self.context)

    def to_command(self) -> ExecutionCommand:
        return ExecutionCommand(
            execution_id=self.execution_id,
            attempt_id=self.attempt_id,
            attempt_number=self.attempt_number,
            action_id=self.action_id,
            agent_id=self.agent_id,
            agent_environment=self.agent_environment,
            action_type=self.action_type,
            payload=dict(self.payload),
            context=dict(self.context),
            idempotency_key=self.idempotency_key,
            correlation_id=self.correlation_id,
            timeout_seconds=self.timeout_seconds,
        )

    @classmethod
    def from_command(
        cls,
        *,
        adapter_name: str,
        command: ExecutionCommand,
        operation: str = "execute",
    ) -> SubprocessExecutionRequest:
        req = cls(
            protocol_version=PROTOCOL_VERSION,
            operation=operation,
            adapter_name=adapter_name,
            execution_id=command.execution_id,
            attempt_id=command.attempt_id,
            attempt_number=command.attempt_number,
            action_id=command.action_id,
            agent_id=command.agent_id,
            agent_environment=command.agent_environment,
            action_type=command.action_type,
            payload=dict(command.payload),
            context=dict(command.context),
            idempotency_key=command.idempotency_key,
            correlation_id=command.correlation_id,
            timeout_seconds=command.timeout_seconds,
        )
        req.validate_protocol_invariants()
        return req


class SubprocessExecutionResponse(BaseModel):
    """Validated JSON response returned over stdout by the isolated worker subprocess."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: str
    outcome: AdapterOutcome
    external_reference: str | None = Field(default=None, max_length=255)
    result_summary: dict[str, Any] = Field(default_factory=dict)
    error_type: str | None = Field(default=None, max_length=120)
    error_message: str | None = Field(default=None, max_length=500, repr=False)
    response_metadata: dict[str, Any] = Field(default_factory=dict)
    retryable: bool = False

    def validate_protocol_invariants(self) -> None:
        if self.protocol_version != PROTOCOL_VERSION:
            raise ProtocolValidationError("Unsupported IPC response protocol version.")
        _ensure_json_compatible(self.result_summary)
        _ensure_json_compatible(self.response_metadata)

    def to_adapter_result(self) -> AdapterResult:
        return AdapterResult(
            outcome=self.outcome,
            external_reference=self.external_reference,
            result_summary=dict(self.result_summary),
            error_type=self.error_type,
            error_message=self.error_message,
            response_metadata=dict(self.response_metadata),
            retryable=self.retryable,
        )

    @classmethod
    def from_adapter_result(cls, result: AdapterResult) -> SubprocessExecutionResponse:
        resp = cls(
            protocol_version=PROTOCOL_VERSION,
            outcome=result.outcome,
            external_reference=result.external_reference,
            result_summary=dict(result.result_summary or {}),
            error_type=result.error_type,
            error_message=(result.error_message[:500] if result.error_message else None),
            response_metadata=dict(result.response_metadata or {}),
            retryable=bool(result.retryable),
        )
        resp.validate_protocol_invariants()
        return resp


def encode_request(request: SubprocessExecutionRequest, *, max_bytes: int) -> bytes:
    """Validate and UTF-8 JSON-encode a subprocess request within ``max_bytes``."""
    request.validate_protocol_invariants()
    try:
        raw = json.dumps(
            request.model_dump(mode="json"),
            allow_nan=False,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolValidationError("Failed to serialize IPC request as strict JSON.") from exc
    if len(raw) > max_bytes:
        raise ProtocolValidationError("Serialized IPC request exceeds maximum allowed size.")
    return raw


def decode_request(raw: bytes, *, max_bytes: int) -> SubprocessExecutionRequest:
    """Strictly parse and validate an incoming IPC request payload."""
    if len(raw) > max_bytes:
        raise ProtocolValidationError("Incoming IPC request exceeds maximum allowed size.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolValidationError("Malformed JSON in IPC request.") from exc
    if not isinstance(data, dict):
        raise ProtocolValidationError("IPC request must be a JSON object.")
    try:
        req = SubprocessExecutionRequest.model_validate(data)
    except ValidationError as exc:
        raise ProtocolValidationError("IPC request failed schema validation.") from exc
    req.validate_protocol_invariants()
    return req


def encode_response(response: SubprocessExecutionResponse, *, max_bytes: int) -> bytes:
    """Validate and UTF-8 JSON-encode a subprocess response within ``max_bytes``."""
    response.validate_protocol_invariants()
    try:
        raw = json.dumps(
            response.model_dump(mode="json"),
            allow_nan=False,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProtocolValidationError("Failed to serialize IPC response as strict JSON.") from exc
    if len(raw) > max_bytes:
        raise ProtocolValidationError("Serialized IPC response exceeds maximum allowed size.")
    return raw


def decode_response(raw: bytes, *, max_bytes: int) -> SubprocessExecutionResponse:
    """Strictly parse and validate a subprocess response payload."""
    if not raw:
        raise ProtocolValidationError("Subprocess exited without returning a response.")
    if len(raw) > max_bytes:
        raise ProtocolValidationError("IPC response exceeds maximum allowed size.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolValidationError("Malformed JSON in IPC response.") from exc
    if not isinstance(data, dict):
        raise ProtocolValidationError("IPC response must be a JSON object.")
    try:
        resp = SubprocessExecutionResponse.model_validate(data)
    except ValidationError as exc:
        raise ProtocolValidationError("IPC response failed schema validation.") from exc
    resp.validate_protocol_invariants()
    return resp
