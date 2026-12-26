"""Standalone LangGraph refund agent workflow controlled by AgentGuard middleware.

Workflow graph:
    verify_identity
      -> prepare_refund
      -> submit_and_evaluate (or resume existing action_id without re-submitting!)
      -> [route]
           - wait_for_approval (bounded polling; never bypasses approval)
           - execute_authorized (only when action status == APPROVED)
           - blocked (DENY, ESCALATED, rejected approval, auth/validation error)
      -> [if UNKNOWN] handle_unknown_outcome (read-only diagnosis + recovery status; NO retry!)
      -> emit_summary (redacted structured result)

Required environment variables for CLI execution (never hardcode API keys):
    AGENTGUARD_BASE_URL=http://127.0.0.1:8000
    AGENTGUARD_API_KEY=<provisioned-agent-api-key>
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph
from pydantic import ValidationError

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
for _path in (str(_ROOT), _SDK_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from agentguard import (  # noqa: E402
    AgentGuardClient,
    AgentGuardSDKError,
    AgentGuardTransportError,
)

from examples.langgraph_refund_agent.config import (  # noqa: E402
    FORBIDDEN_AGENT_STATE_KEYS,
    RefundAgentConfig,
    redact_sensitive_text,
)
from examples.langgraph_refund_agent.refund_tool import (  # noqa: E402
    REFUND_ACTION_TYPE,
    RefundRequest,
    RefundTool,
    inspect_unknown_outcome,
    poll_action_until_decided,
)
from integrations.langgraph import (  # noqa: E402
    ProtectedExecutionBypassError,
    ProtectedToolOutcome,
    assert_no_secrets_in_state,
)


class RefundAgentState(TypedDict, total=False):
    """Secret-free state carried across the LangGraph refund agent nodes."""

    # Caller inputs
    customer_request: str
    order_id: str
    amount: int
    currency: str
    payment_intent_id: str | None
    charge_id: str | None
    reason: str
    context: dict[str, Any]
    idempotency_key: str

    # Optional resume inputs (never generate a new idempotency_key when resuming!)
    action_id: str | None
    execution_id: str | None

    # AgentGuard identity & lifecycle outputs
    agent_id: str | None
    agent_name: str | None
    action_type: str
    action_status: str | None
    correlation_id: str | None
    idempotent_replay: bool
    policy_decision: str | None
    risk_level: str | None
    risk_score: int | None
    approval_required: bool
    approval_id: str | None
    approval_status: str | None
    approval_polls: int
    execution_status: str | None
    external_reference: str | None
    outcome: str | None
    diagnosis_category: str | None
    diagnosis_certainty: str | None
    may_have_executed: bool | None
    recovery_decision_id: str | None
    recovery_action: str | None
    recovery_status: str | None
    error: dict[str, Any] | None
    summary: dict[str, Any]


def _collect_state_keys(value: Any, *, depth: int = 0) -> set[str]:
    """Recursively gather lowercase mapping keys (bounded depth) for secret-key checks."""
    if depth > 6:
        return set()
    keys: set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            keys.add(str(k).lower())
            keys.update(_collect_state_keys(v, depth=depth + 1))
    elif isinstance(value, (list, tuple)):
        for item in value:
            keys.update(_collect_state_keys(item, depth=depth + 1))
    return keys


def assert_clean_refund_state(state: dict[str, Any]) -> None:
    """Enforce shared LangGraph secret checks and refund-agent guards (including nested dicts)."""
    from integrations.langgraph import FORBIDDEN_STATE_KEYS

    if not isinstance(state, dict):
        raise ProtectedExecutionBypassError("Refund agent state must be a mapping.")
    assert_no_secrets_in_state(state)
    all_keys = _collect_state_keys(state)
    forbidden = all_keys & (FORBIDDEN_STATE_KEYS | FORBIDDEN_AGENT_STATE_KEYS)
    if forbidden:
        raise ProtectedExecutionBypassError(
            "Payment, database, or reviewer credentials must not enter LangGraph state."
        )


class RefundAgentRunner:
    """Protected wrapper encapsulating the compiled LangGraph workflow.

    Only ``invoke()`` is public so callers cannot bypass pre-graph state validation
    (LangGraph's TypedDict runtime silently strips undeclared keys before node entry).
    """

    def __init__(self, compiled_graph: Any) -> None:
        self._graph = compiled_graph

    def invoke(self, initial_state: RefundAgentState | dict[str, Any]) -> dict[str, Any]:
        """Validate raw input state (including nested mappings) before invoking the graph."""
        raw_state = dict(initial_state)
        assert_clean_refund_state(raw_state)
        return dict(self._graph.invoke(raw_state))


def _safe_error(code: str, message: str | None) -> dict[str, str]:
    safe_msg = redact_sensitive_text(message or "AgentGuard request failed.")
    return {"code": code, "message": safe_msg}


def _map_execution_status(status: str) -> str:
    if status == "SUCCEEDED":
        return ProtectedToolOutcome.EXECUTED.value
    if status in ("UNKNOWN", "RECONCILING", "EXECUTING"):
        return ProtectedToolOutcome.UNKNOWN.value
    if status == "FAILED":
        return ProtectedToolOutcome.FAILED.value
    return ProtectedToolOutcome.BLOCKED.value


def _build_refund_request(state: RefundAgentState) -> RefundRequest:
    return RefundRequest(
        order_id=state["order_id"],
        amount=state["amount"],
        currency=state.get("currency", "USD"),
        payment_intent_id=state.get("payment_intent_id"),
        charge_id=state.get("charge_id"),
        reason=state.get("reason", "requested_by_customer"),  # type: ignore[arg-type]
    )


def _build_refund_agent_graph(
    *,
    client: AgentGuardClient,
    wait_for_approval: bool = True,
    max_poll_attempts: int = 30,
    poll_interval_seconds: float = 2.0,
    request_recovery_decision_on_unknown: bool = False,
    sleep_fn: Callable[[float], None] = time.sleep,
):
    """Internal graph builder; use public ``build_refund_agent()`` or ``run_refund_agent()``."""
    refund_tool = RefundTool(client)

    def verify_identity(state: RefundAgentState) -> dict[str, Any]:
        assert_clean_refund_state(dict(state))
        try:
            identity = client.agents.me()
        except AgentGuardTransportError as exc:
            return {
                "outcome": ProtectedToolOutcome.UNKNOWN.value,
                "error": _safe_error(exc.code, exc.message),
            }
        except AgentGuardSDKError as exc:
            return {
                "outcome": ProtectedToolOutcome.ERROR.value,
                "error": _safe_error(exc.code, exc.message),
            }
        return {
            "agent_id": str(identity.id),
            "agent_name": identity.name,
            "action_type": REFUND_ACTION_TYPE,
            "idempotent_replay": False,
            "approval_required": False,
            "approval_polls": 0,
            "error": None,
        }

    def route_after_identity(state: RefundAgentState) -> str:
        if state.get("error") is not None:
            return "blocked"
        return "prepare_refund"

    def prepare_refund(state: RefundAgentState) -> dict[str, Any]:
        assert_clean_refund_state(dict(state))
        idem_key = state.get("idempotency_key")
        if not isinstance(idem_key, str) or not idem_key.strip():
            return {
                "outcome": ProtectedToolOutcome.ERROR.value,
                "error": _safe_error(
                    "MISSING_IDEMPOTENCY_KEY",
                    "Caller must provide a stable idempotency_key.",
                ),
            }
        # If resuming an existing action_id, preserve caller idempotency_key & skip payload errors.
        if state.get("action_id"):
            return {"idempotency_key": idem_key.strip(), "action_type": REFUND_ACTION_TYPE}
        try:
            _build_refund_request(state)
        except (KeyError, ValidationError):
            return {
                "outcome": ProtectedToolOutcome.ERROR.value,
                "error": _safe_error(
                    "INVALID_REFUND_REQUEST",
                    "Refund request failed validation before submitting to AgentGuard.",
                ),
            }
        return {"idempotency_key": idem_key.strip(), "action_type": REFUND_ACTION_TYPE}

    def route_after_prepare(state: RefundAgentState) -> str:
        if state.get("error") is not None:
            return "blocked"
        return "submit_and_evaluate"

    def submit_and_evaluate(state: RefundAgentState) -> dict[str, Any]:
        existing_action_id = state.get("action_id")
        if existing_action_id:
            # Resume path: never create a duplicate submission or regenerate idempotency_key.
            try:
                action = client.actions.get(existing_action_id)
                if action.status == "RECEIVED":
                    evaluation = client.actions.evaluate(existing_action_id)
                else:
                    evaluation = client.actions.get_evaluation(existing_action_id)
            except AgentGuardTransportError as exc:
                return {
                    "outcome": ProtectedToolOutcome.UNKNOWN.value,
                    "error": _safe_error(exc.code, exc.message),
                }
            except AgentGuardSDKError as exc:
                return {
                    "outcome": ProtectedToolOutcome.ERROR.value,
                    "error": _safe_error(exc.code, exc.message),
                }

            updates: dict[str, Any] = {
                "action_id": str(action.id),
                "action_status": evaluation.status,
                "idempotency_key": action.idempotency_key,
                "correlation_id": evaluation.correlation_id,
                "idempotent_replay": True,
                "policy_decision": evaluation.policy.decision if evaluation.policy else None,
                "risk_level": (
                    evaluation.risk_assessment.risk_level if evaluation.risk_assessment else None
                ),
                "risk_score": (
                    evaluation.risk_assessment.risk_score if evaluation.risk_assessment else None
                ),
                "approval_id": str(evaluation.approval.id) if evaluation.approval else None,
                "approval_status": evaluation.approval.status if evaluation.approval else None,
                "approval_required": evaluation.status == "AWAITING_APPROVAL",
            }
            if evaluation.status == "APPROVED":
                updates["outcome"] = "READY_TO_EXECUTE"
            elif evaluation.status == "AWAITING_APPROVAL":
                updates["outcome"] = ProtectedToolOutcome.APPROVAL_REQUIRED.value
            elif evaluation.status == "REJECTED":
                updates["outcome"] = ProtectedToolOutcome.DENIED.value
            elif evaluation.status in ("EXECUTING", "COMPLETED", "FAILED", "ESCALATED"):
                updates["outcome"] = "CHECK_EXISTING_EXECUTION"
            else:
                updates["outcome"] = ProtectedToolOutcome.BLOCKED.value
            return updates

        # Fresh submission path via reusable ProtectedTool.
        refund = _build_refund_request(state)
        pre_result, evaluation = refund_tool.submit_and_evaluate(
            refund=refund,
            idempotency_key=state["idempotency_key"],
            context=dict(state.get("context") or {"source": "langgraph_refund_agent"}),
            correlation_id=state.get("correlation_id"),
        )
        assert pre_result is not None
        updates = {
            "action_id": pre_result.action_id,
            "action_status": evaluation.status if evaluation is not None else None,
            "correlation_id": pre_result.correlation_id,
            "idempotent_replay": pre_result.idempotent_replay,
            "policy_decision": pre_result.policy_decision,
            "risk_level": pre_result.risk_level,
            "risk_score": (
                evaluation.risk_assessment.risk_score
                if evaluation is not None and evaluation.risk_assessment is not None
                else None
            ),
            "approval_required": pre_result.approval_required,
            "approval_id": pre_result.approval_id,
            "approval_status": pre_result.approval_status,
        }
        if evaluation is not None and evaluation.status == "APPROVED":
            updates["outcome"] = "READY_TO_EXECUTE"
        elif evaluation is not None and evaluation.status in (
            "EXECUTING",
            "COMPLETED",
            "FAILED",
        ):
            # Idempotent replay hit an action that has already been executed!
            updates["outcome"] = "CHECK_EXISTING_EXECUTION"
        else:
            updates["outcome"] = pre_result.outcome.value
            if pre_result.error_code is not None:
                updates["error"] = _safe_error(pre_result.error_code, pre_result.error_message)
        return updates

    def route_after_evaluation(state: RefundAgentState) -> str:
        outcome = state.get("outcome")
        if outcome == "READY_TO_EXECUTE" and state.get("action_id"):
            return "execute_authorized"
        if outcome == "CHECK_EXISTING_EXECUTION" and state.get("action_id"):
            return "check_existing_execution"
        if outcome == ProtectedToolOutcome.APPROVAL_REQUIRED.value and state.get("action_id"):
            return "wait_for_approval"
        return "blocked"

    def wait_for_approval_node(state: RefundAgentState) -> dict[str, Any]:
        if not wait_for_approval:
            return {
                "outcome": ProtectedToolOutcome.APPROVAL_REQUIRED.value,
                "approval_required": True,
                "approval_polls": 0,
            }
        action_id = state["action_id"]
        assert action_id is not None
        poll_result = poll_action_until_decided(
            client,
            action_id=action_id,
            max_attempts=max_poll_attempts,
            poll_interval_seconds=poll_interval_seconds,
            sleep_fn=sleep_fn,
        )
        updates: dict[str, Any] = {
            "action_status": poll_result.action_status,
            "approval_id": poll_result.approval_id,
            "approval_status": poll_result.approval_status,
            "approval_polls": poll_result.polls_performed,
            "approval_required": poll_result.action_status == "AWAITING_APPROVAL",
        }
        if poll_result.error_code is not None:
            updates["error"] = _safe_error(poll_result.error_code, poll_result.error_message)
            updates["outcome"] = (
                ProtectedToolOutcome.UNKNOWN.value
                if poll_result.action_status == "UNKNOWN"
                else ProtectedToolOutcome.ERROR.value
            )
        elif poll_result.action_status == "APPROVED":
            updates["outcome"] = "READY_TO_EXECUTE"
        elif poll_result.action_status == "REJECTED" or poll_result.approval_status == "REJECTED":
            updates["outcome"] = ProtectedToolOutcome.DENIED.value
        elif poll_result.timed_out:
            updates["outcome"] = ProtectedToolOutcome.APPROVAL_REQUIRED.value
        elif poll_result.action_status in ("EXECUTING", "COMPLETED", "FAILED"):
            updates["outcome"] = "CHECK_EXISTING_EXECUTION"
        else:
            # e.g., ESCALATED after approval expiry.
            updates["outcome"] = ProtectedToolOutcome.BLOCKED.value
        return updates

    def route_after_approval(state: RefundAgentState) -> str:
        outcome = state.get("outcome")
        if outcome == "READY_TO_EXECUTE":
            return "execute_authorized"
        if outcome == "CHECK_EXISTING_EXECUTION":
            return "check_existing_execution"
        return "blocked"

    def check_existing_execution(state: RefundAgentState) -> dict[str, Any]:
        action_id = state.get("action_id")
        if not action_id:
            return {
                "outcome": ProtectedToolOutcome.BLOCKED.value,
                "error": _safe_error("MISSING_ACTION_ID", "No action_id available to inspect."),
            }
        try:
            execution = client.actions.get_execution(action_id)
        except AgentGuardTransportError as exc:
            return {
                "outcome": ProtectedToolOutcome.UNKNOWN.value,
                "execution_status": "UNKNOWN",
                "error": _safe_error(exc.code, exc.message),
            }
        except AgentGuardSDKError as exc:
            if exc.code in ("NOT_FOUND", "EXECUTION_NOT_FOUND"):
                return {"outcome": ProtectedToolOutcome.BLOCKED.value}
            return {
                "outcome": ProtectedToolOutcome.ERROR.value,
                "error": _safe_error(exc.code, exc.message),
            }
        return {
            "execution_id": str(execution.id),
            "execution_status": execution.status,
            "external_reference": execution.external_reference,
            "idempotent_replay": True,
            "outcome": _map_execution_status(execution.status),
        }

    def execute_authorized(state: RefundAgentState) -> dict[str, Any]:
        action_id = state.get("action_id")
        if not action_id:
            return {
                "outcome": ProtectedToolOutcome.BLOCKED.value,
                "error": _safe_error("MISSING_ACTION_ID", "No approved action_id to execute."),
            }
        try:
            execution = client.actions.execute(action_id)
        except AgentGuardTransportError as exc:
            # Critical safety invariant: never retry ambiguous execution transport errors.
            return {
                "outcome": ProtectedToolOutcome.UNKNOWN.value,
                "execution_status": "UNKNOWN",
                "error": _safe_error(exc.code, exc.message),
            }
        except AgentGuardSDKError as exc:
            return {
                "outcome": ProtectedToolOutcome.BLOCKED.value,
                "error": _safe_error(exc.code, exc.message),
            }

        error_payload: dict[str, Any] | None = None
        if isinstance(execution.error, dict) and execution.error.get("error_type"):
            error_payload = _safe_error(
                str(execution.error["error_type"]),
                execution.error.get("error_message"),
            )

        return {
            "execution_id": str(execution.id),
            "execution_status": execution.status,
            "external_reference": execution.external_reference,
            "idempotent_replay": bool(
                state.get("idempotent_replay") or execution.idempotent_replay
            ),
            "outcome": _map_execution_status(execution.status),
            "error": error_payload,
        }

    def route_after_execution(state: RefundAgentState) -> str:
        if state.get("outcome") == ProtectedToolOutcome.UNKNOWN.value and state.get("execution_id"):
            return "handle_unknown_outcome"
        return "emit_summary"

    def handle_unknown_outcome(state: RefundAgentState) -> dict[str, Any]:
        execution_id = state.get("execution_id")
        if not execution_id:
            return {"outcome": ProtectedToolOutcome.UNKNOWN.value}
        summary = inspect_unknown_outcome(
            client,
            execution_id=execution_id,
            request_recovery_decision=request_recovery_decision_on_unknown,
        )
        return {
            "outcome": ProtectedToolOutcome.UNKNOWN.value,
            "diagnosis_category": summary.diagnosis_category,
            "diagnosis_certainty": summary.diagnosis_certainty,
            "may_have_executed": summary.may_have_executed,
            "recovery_decision_id": summary.recovery_decision_id,
            "recovery_action": summary.recovery_action,
            "recovery_status": summary.recovery_status,
        }

    def blocked(state: RefundAgentState) -> dict[str, Any]:
        return {
            "outcome": state.get("outcome") or ProtectedToolOutcome.BLOCKED.value,
            "execution_id": state.get("execution_id"),
            "execution_status": state.get("execution_status"),
        }

    def emit_summary(state: RefundAgentState) -> dict[str, Any]:
        summary = {
            "agent_id": state.get("agent_id"),
            "agent_name": state.get("agent_name"),
            "action_id": state.get("action_id"),
            "action_type": state.get("action_type", REFUND_ACTION_TYPE),
            "action_status": state.get("action_status"),
            "correlation_id": state.get("correlation_id"),
            "idempotency_key": state.get("idempotency_key"),
            "idempotent_replay": bool(state.get("idempotent_replay", False)),
            "policy_decision": state.get("policy_decision"),
            "risk_level": state.get("risk_level"),
            "risk_score": state.get("risk_score"),
            "approval_required": bool(state.get("approval_required", False)),
            "approval_id": state.get("approval_id"),
            "approval_status": state.get("approval_status"),
            "approval_polls": state.get("approval_polls", 0),
            "execution_id": state.get("execution_id"),
            "execution_status": state.get("execution_status"),
            "external_reference": state.get("external_reference"),
            "outcome": state.get("outcome") or ProtectedToolOutcome.BLOCKED.value,
            "diagnosis_category": state.get("diagnosis_category"),
            "diagnosis_certainty": state.get("diagnosis_certainty"),
            "may_have_executed": state.get("may_have_executed"),
            "recovery_decision_id": state.get("recovery_decision_id"),
            "recovery_action": state.get("recovery_action"),
            "recovery_status": state.get("recovery_status"),
            "error": state.get("error"),
        }
        return {"summary": summary}

    graph = StateGraph(RefundAgentState)
    graph.add_node("verify_identity", verify_identity)
    graph.add_node("prepare_refund", prepare_refund)
    graph.add_node("submit_and_evaluate", submit_and_evaluate)
    graph.add_node("wait_for_approval", wait_for_approval_node)
    graph.add_node("check_existing_execution", check_existing_execution)
    graph.add_node("execute_authorized", execute_authorized)
    graph.add_node("handle_unknown_outcome", handle_unknown_outcome)
    graph.add_node("blocked", blocked)
    graph.add_node("emit_summary", emit_summary)

    graph.set_entry_point("verify_identity")
    graph.add_conditional_edges(
        "verify_identity",
        route_after_identity,
        {"prepare_refund": "prepare_refund", "blocked": "blocked"},
    )
    graph.add_conditional_edges(
        "prepare_refund",
        route_after_prepare,
        {"submit_and_evaluate": "submit_and_evaluate", "blocked": "blocked"},
    )
    graph.add_conditional_edges(
        "submit_and_evaluate",
        route_after_evaluation,
        {
            "execute_authorized": "execute_authorized",
            "check_existing_execution": "check_existing_execution",
            "wait_for_approval": "wait_for_approval",
            "blocked": "blocked",
        },
    )
    graph.add_conditional_edges(
        "wait_for_approval",
        route_after_approval,
        {
            "execute_authorized": "execute_authorized",
            "check_existing_execution": "check_existing_execution",
            "blocked": "blocked",
        },
    )
    graph.add_conditional_edges(
        "check_existing_execution",
        route_after_execution,
        {"handle_unknown_outcome": "handle_unknown_outcome", "emit_summary": "emit_summary"},
    )
    graph.add_conditional_edges(
        "execute_authorized",
        route_after_execution,
        {"handle_unknown_outcome": "handle_unknown_outcome", "emit_summary": "emit_summary"},
    )
    graph.add_edge("handle_unknown_outcome", "emit_summary")
    graph.add_edge("blocked", "emit_summary")
    graph.add_edge("emit_summary", END)

    return graph.compile()


def build_refund_agent(
    *,
    client: AgentGuardClient,
    wait_for_approval: bool = True,
    max_poll_attempts: int = 30,
    poll_interval_seconds: float = 2.0,
    request_recovery_decision_on_unknown: bool = False,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> RefundAgentRunner:
    """Return a hardened ``RefundAgentRunner`` enforcing pre-graph secret validation."""
    compiled = _build_refund_agent_graph(
        client=client,
        wait_for_approval=wait_for_approval,
        max_poll_attempts=max_poll_attempts,
        poll_interval_seconds=poll_interval_seconds,
        request_recovery_decision_on_unknown=request_recovery_decision_on_unknown,
        sleep_fn=sleep_fn,
    )
    return RefundAgentRunner(compiled)


def run_refund_agent(
    *,
    config: RefundAgentConfig,
    initial_state: RefundAgentState,
    wait_for_approval: bool = True,
    request_recovery_decision_on_unknown: bool = False,
) -> dict[str, Any]:
    """Run the external LangGraph refund agent and return a redacted structured summary."""
    with AgentGuardClient(
        base_url=config.base_url,
        api_key=config.api_key,
        timeout=config.timeout_seconds,
    ) as client:
        runner = build_refund_agent(
            client=client,
            wait_for_approval=wait_for_approval,
            max_poll_attempts=config.max_poll_attempts,
            poll_interval_seconds=config.poll_interval_seconds,
            request_recovery_decision_on_unknown=request_recovery_decision_on_unknown,
        )
        final_state = runner.invoke(initial_state)
    summary = dict(final_state.get("summary") or {})
    # Final defense-in-depth redaction before returning/printing.
    return json.loads(
        redact_sensitive_text(
            json.dumps(summary),
            extra_secrets=(config.api_key,),
        )
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m examples.langgraph_refund_agent.agent",
        description="External LangGraph refund agent protected by AgentGuard.",
    )
    parser.add_argument("--order-id", required=True, help="Customer order identifier.")
    parser.add_argument("--amount", required=True, type=int, help="Refund amount in minor units.")
    parser.add_argument("--currency", default="USD", help="3-letter ISO currency code.")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--payment-intent-id", help="Stripe payment intent ID (pi_...).")
    target.add_argument("--charge-id", help="Stripe charge ID (ch_...).")
    parser.add_argument(
        "--reason",
        default="requested_by_customer",
        choices=("duplicate", "fraudulent", "requested_by_customer"),
    )
    parser.add_argument(
        "--idempotency-key",
        required=True,
        help="Stable caller-owned idempotency key (reused on resume).",
    )
    parser.add_argument(
        "--resume-action-id",
        default=None,
        help="Resume an existing AgentGuard action_id without re-submitting.",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="Return immediately with APPROVAL_REQUIRED instead of polling.",
    )
    parser.add_argument(
        "--request-recovery-decision",
        action="store_true",
        help="Ask AgentGuard Recovery Engine to evaluate an UNKNOWN execution (read/record only).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        config = RefundAgentConfig.from_env()
    except ValueError as exc:
        print(json.dumps({"error": "CONFIGURATION_ERROR", "message": str(exc)}), file=sys.stderr)
        return 1

    state: RefundAgentState = {
        "customer_request": f"Refund order {args.order_id} for {args.amount} {args.currency}",
        "order_id": args.order_id,
        "amount": args.amount,
        "currency": args.currency,
        "payment_intent_id": args.payment_intent_id,
        "charge_id": args.charge_id,
        "reason": args.reason,
        "context": {"source": "examples/langgraph_refund_agent"},
        "idempotency_key": args.idempotency_key,
    }
    if args.resume_action_id:
        state["action_id"] = args.resume_action_id

    try:
        summary = run_refund_agent(
            config=config,
            initial_state=state,
            wait_for_approval=not args.no_wait,
            request_recovery_decision_on_unknown=args.request_recovery_decision,
        )
    except Exception as exc:  # noqa: BLE001 — never print raw credentials in tracebacks
        print(
            json.dumps(
                {
                    "error": exc.__class__.__name__,
                    "message": redact_sensitive_text(str(exc), extra_secrets=(config.api_key,)),
                }
            ),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary.get("outcome") in ("EXECUTED", "APPROVAL_REQUIRED", "UNKNOWN") else 1


if __name__ == "__main__":
    raise SystemExit(main())
