"""LangGraph state schema for AgentGuard-protected workflows.

Security invariant: API keys, reviewer keys, Authorization headers, and raw credentials
MUST NEVER be stored in LangGraph state (which may be logged or checkpointed).
"""

from __future__ import annotations

from typing import Any, TypedDict

FORBIDDEN_STATE_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "reviewer_key",
        "reviewer_api_key",
        "authorization",
        "password",
        "secret",
        "api_key_pepper",
    }
)


class AgentGuardGraphState(TypedDict, total=False):
    """Typed state passed across AgentGuard LangGraph workflow nodes."""

    task_input: str
    action_type: str
    tool_name: str
    requested_payload: dict[str, Any]
    context: dict[str, Any]
    idempotency_key: str
    action_id: str | None
    execution_id: str | None
    correlation_id: str | None
    idempotent_replay: bool
    policy_decision: str | None
    risk_level: str | None
    approval_required: bool
    approval_id: str | None
    approval_status: str | None
    execution_status: str | None
    outcome: str | None
    result: dict[str, Any] | None
    error: dict[str, Any] | None


def assert_no_secrets_in_state(state: dict[str, Any]) -> None:
    """Reject credential keys accidentally placed into LangGraph state."""
    from integrations.langgraph.exceptions import ProtectedExecutionBypassError

    present = {str(k).lower() for k in state} & FORBIDDEN_STATE_KEYS
    if present:
        raise ProtectedExecutionBypassError(
            "Credentials or secret fields must not be stored in LangGraph state."
        )
