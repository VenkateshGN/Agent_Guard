"""Deterministic LangGraph StateGraph wiring AgentGuard-protected tool execution."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from langgraph.graph import END, StateGraph

_SDK_DIR = str(Path(__file__).resolve().parents[2] / "sdk" / "python")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)

from agentguard import (  # noqa: E402
    AgentGuardClient,
    AgentGuardSDKError,
    AgentGuardTransportError,
)

from integrations.langgraph.protected_tool import ProtectedTool  # noqa: E402
from integrations.langgraph.schemas import ProtectedToolOutcome  # noqa: E402
from integrations.langgraph.state import AgentGuardGraphState, assert_no_secrets_in_state  # noqa: E402


def build_agentguard_graph(
    *,
    client: AgentGuardClient,
    planner: Callable[[AgentGuardGraphState], dict[str, Any]] | None = None,
):
    """Compile a deterministic LangGraph workflow enforcing AgentGuard authorization.

    ``client`` is closed over by the nodes and is NEVER placed inside graph state.
    """

    def receive_request(state: AgentGuardGraphState) -> dict[str, Any]:
        assert_no_secrets_in_state(dict(state))
        return {
            "approval_required": False,
            "idempotent_replay": False,
            "result": None,
            "error": None,
        }

    def prepare_action(state: AgentGuardGraphState) -> dict[str, Any]:
        assert_no_secrets_in_state(dict(state))
        if planner is not None:
            updates = planner(state)
            assert_no_secrets_in_state(updates)
            return updates
        return {}

    def submit_and_evaluate(state: AgentGuardGraphState) -> dict[str, Any]:
        tool = ProtectedTool(
            client=client,
            action_type=state["action_type"],
            tool_name=state.get("tool_name") or state["action_type"],
        )
        pre_result, evaluation = tool.submit_and_evaluate(
            requested_payload=dict(state.get("requested_payload") or {}),
            idempotency_key=state["idempotency_key"],
            context=dict(state.get("context") or {}),
        )
        assert pre_result is not None
        updates: dict[str, Any] = {
            "action_id": pre_result.action_id,
            "correlation_id": pre_result.correlation_id,
            "idempotent_replay": pre_result.idempotent_replay,
            "policy_decision": pre_result.policy_decision,
            "risk_level": pre_result.risk_level,
            "approval_required": pre_result.approval_required,
            "approval_id": pre_result.approval_id,
            "approval_status": pre_result.approval_status,
        }
        if evaluation is not None and evaluation.status == "APPROVED":
            updates["outcome"] = "READY_TO_EXECUTE"
        else:
            updates["outcome"] = pre_result.outcome.value
            if pre_result.error_code is not None:
                updates["error"] = {
                    "code": pre_result.error_code,
                    "message": pre_result.error_message,
                }
        return updates

    def route_after_evaluation(state: AgentGuardGraphState) -> str:
        if state.get("outcome") == "READY_TO_EXECUTE" and state.get("action_id"):
            return "execute_authorized"
        if state.get("outcome") == ProtectedToolOutcome.APPROVAL_REQUIRED.value:
            return "await_approval"
        return "blocked"

    def execute_authorized(state: AgentGuardGraphState) -> dict[str, Any]:
        action_id = state.get("action_id")
        if not action_id:
            return {
                "outcome": ProtectedToolOutcome.BLOCKED.value,
                "error": {"code": "MISSING_ACTION_ID", "message": "No authorized action_id."},
            }
        try:
            execution = client.actions.execute(action_id)
        except AgentGuardTransportError as exc:
            # Do NOT retry ambiguous transport failures.
            return {
                "outcome": ProtectedToolOutcome.UNKNOWN.value,
                "execution_status": "UNKNOWN",
                "error": {"code": exc.code, "message": exc.message},
            }
        except AgentGuardSDKError as exc:
            return {
                "outcome": ProtectedToolOutcome.BLOCKED.value,
                "error": {"code": exc.code, "message": exc.message},
            }

        if execution.status == "SUCCEEDED":
            outcome = ProtectedToolOutcome.EXECUTED.value
        elif execution.status in ("UNKNOWN", "RECONCILING", "EXECUTING"):
            outcome = ProtectedToolOutcome.UNKNOWN.value
        elif execution.status == "FAILED":
            outcome = ProtectedToolOutcome.FAILED.value
        else:
            outcome = ProtectedToolOutcome.BLOCKED.value

        return {
            "execution_id": str(execution.id),
            "execution_status": execution.status,
            "outcome": outcome,
            "result": dict(execution.result or {}),
            "error": (
                {"code": execution.error.get("error_type")}
                if isinstance(execution.error, dict) and execution.error.get("error_type")
                else None
            ),
        }

    def await_approval(state: AgentGuardGraphState) -> dict[str, Any]:
        return {
            "outcome": ProtectedToolOutcome.APPROVAL_REQUIRED.value,
            "approval_required": True,
            "execution_id": None,
            "execution_status": None,
        }

    def blocked(state: AgentGuardGraphState) -> dict[str, Any]:
        return {
            "outcome": state.get("outcome") or ProtectedToolOutcome.BLOCKED.value,
            "execution_id": None,
            "execution_status": None,
        }

    def finalize_result(state: AgentGuardGraphState) -> dict[str, Any]:
        return {"outcome": state.get("outcome") or ProtectedToolOutcome.BLOCKED.value}

    graph = StateGraph(AgentGuardGraphState)
    graph.add_node("receive_request", receive_request)
    graph.add_node("prepare_action", prepare_action)
    graph.add_node("submit_and_evaluate", submit_and_evaluate)
    graph.add_node("execute_authorized", execute_authorized)
    graph.add_node("await_approval", await_approval)
    graph.add_node("blocked", blocked)
    graph.add_node("finalize_result", finalize_result)

    graph.set_entry_point("receive_request")
    graph.add_edge("receive_request", "prepare_action")
    graph.add_edge("prepare_action", "submit_and_evaluate")
    graph.add_conditional_edges(
        "submit_and_evaluate",
        route_after_evaluation,
        {
            "execute_authorized": "execute_authorized",
            "await_approval": "await_approval",
            "blocked": "blocked",
        },
    )
    graph.add_edge("execute_authorized", "finalize_result")
    graph.add_edge("await_approval", "finalize_result")
    graph.add_edge("blocked", "finalize_result")
    graph.add_edge("finalize_result", END)

    return graph.compile()
