"""ProtectedTool wrapper enforcing that actions execute strictly through AgentGuard.

Critical execution boundary:
- ``ProtectedTool`` NEVER accepts or invokes a local Python business-logic callable.
- All execution happens exclusively via AgentGuard's ``POST /api/v1/actions/{id}/execute``
  endpoint (invoking the server-registered ``ExecutionAdapter``).
- Unregistered server-side action types fail closed with ``422 UNSUPPORTED_ACTION_TYPE``
  rather than falling back to direct local execution.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# Ensure repo-local SDK is importable when running from source without editable install.
_SDK_DIR = str(Path(__file__).resolve().parents[2] / "sdk" / "python")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)

from agentguard import (  # noqa: E402
    AgentGuardClient,
    AgentGuardSDKError,
    AgentGuardTransportError,
    Evaluation,
)

from integrations.langgraph.schemas import ProtectedToolOutcome, ProtectedToolResult  # noqa: E402

_ACTION_APPROVED = "APPROVED"
_ACTION_AWAITING_APPROVAL = "AWAITING_APPROVAL"
_ACTION_REJECTED = "REJECTED"
_ACTION_EXECUTED_STATUSES = frozenset({"SUCCEEDED"})
_ACTION_UNKNOWN_STATUSES = frozenset({"UNKNOWN", "RECONCILING", "EXECUTING"})
_ACTION_FAILED_STATUSES = frozenset({"FAILED"})


def _policy_decision(evaluation: Evaluation) -> str | None:
    return evaluation.policy.decision if evaluation.policy is not None else None


def _risk_level(evaluation: Evaluation) -> str | None:
    return evaluation.risk_assessment.risk_level if evaluation.risk_assessment is not None else None


def _approval_fields(evaluation: Evaluation) -> tuple[bool, str | None, str | None]:
    if evaluation.status == _ACTION_AWAITING_APPROVAL or (
        evaluation.approval is not None and evaluation.approval.status == "PENDING"
    ):
        return (
            True,
            str(evaluation.approval.id) if evaluation.approval is not None else None,
            evaluation.approval.status if evaluation.approval is not None else None,
        )
    if evaluation.approval is not None:
        return (False, str(evaluation.approval.id), evaluation.approval.status)
    return (False, None, None)


class ProtectedTool:
    """Reusable wrapper forcing a LangGraph tool call through AgentGuard's REST pipeline."""

    def __init__(
        self,
        *,
        client: AgentGuardClient,
        action_type: str,
        tool_name: str,
        adapter_ref: str | None = None,
        description: str | None = None,
    ) -> None:
        self._client = client
        self.action_type = action_type
        self.tool_name = tool_name
        # Server-side adapter identifier metadata only; never a local executable callable.
        self.adapter_ref = adapter_ref
        self.description = description

    def submit_and_evaluate(
        self,
        *,
        requested_payload: dict[str, Any],
        idempotency_key: str,
        context: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> tuple[ProtectedToolResult | None, Evaluation | None]:
        """Submit and evaluate an action without executing it yet."""
        try:
            action = self._client.actions.submit(
                action_type=self.action_type,
                name=self.tool_name,
                idempotency_key=idempotency_key,
                requested_payload=requested_payload,
                context=context or {},
                description=self.description,
                correlation_id=correlation_id,
            )
        except AgentGuardTransportError as exc:
            return (
                ProtectedToolResult(
                    tool_name=self.tool_name,
                    action_type=self.action_type,
                    idempotency_key=idempotency_key,
                    outcome=ProtectedToolOutcome.UNKNOWN,
                    error_code=exc.code,
                    error_message=exc.message,
                ),
                None,
            )
        except AgentGuardSDKError as exc:
            return (
                ProtectedToolResult(
                    tool_name=self.tool_name,
                    action_type=self.action_type,
                    idempotency_key=idempotency_key,
                    outcome=ProtectedToolOutcome.ERROR,
                    error_code=exc.code,
                    error_message=exc.message,
                ),
                None,
            )

        try:
            if action.status == "RECEIVED":
                evaluation = self._client.actions.evaluate(action.id)
            else:
                evaluation = self._client.actions.get_evaluation(action.id)
        except AgentGuardTransportError as exc:
            return (
                ProtectedToolResult(
                    tool_name=self.tool_name,
                    action_type=self.action_type,
                    idempotency_key=idempotency_key,
                    outcome=ProtectedToolOutcome.UNKNOWN,
                    action_id=str(action.id),
                    correlation_id=action.correlation_id,
                    idempotent_replay=action.idempotent_replay,
                    error_code=exc.code,
                    error_message=exc.message,
                ),
                None,
            )
        except AgentGuardSDKError as exc:
            return (
                ProtectedToolResult(
                    tool_name=self.tool_name,
                    action_type=self.action_type,
                    idempotency_key=idempotency_key,
                    outcome=ProtectedToolOutcome.ERROR,
                    action_id=str(action.id),
                    correlation_id=action.correlation_id,
                    idempotent_replay=action.idempotent_replay,
                    error_code=exc.code,
                    error_message=exc.message,
                ),
                None,
            )

        approval_req, approval_id, approval_status = _approval_fields(evaluation)
        if evaluation.status == _ACTION_APPROVED:
            # Return partial context (None error) so caller proceeds ONLY to authorized execute().
            return (
                ProtectedToolResult(
                    tool_name=self.tool_name,
                    action_type=self.action_type,
                    idempotency_key=idempotency_key,
                    outcome=ProtectedToolOutcome.BLOCKED,
                    action_id=str(action.id),
                    correlation_id=evaluation.correlation_id,
                    idempotent_replay=action.idempotent_replay or evaluation.idempotent_replay,
                    policy_decision=_policy_decision(evaluation),
                    risk_level=_risk_level(evaluation),
                    approval_required=False,
                    approval_id=approval_id,
                    approval_status=approval_status,
                ),
                evaluation,
            )

        if approval_req:
            return (
                ProtectedToolResult(
                    tool_name=self.tool_name,
                    action_type=self.action_type,
                    idempotency_key=idempotency_key,
                    outcome=ProtectedToolOutcome.APPROVAL_REQUIRED,
                    action_id=str(action.id),
                    correlation_id=evaluation.correlation_id,
                    idempotent_replay=action.idempotent_replay or evaluation.idempotent_replay,
                    policy_decision=_policy_decision(evaluation),
                    risk_level=_risk_level(evaluation),
                    approval_required=True,
                    approval_id=approval_id,
                    approval_status=approval_status,
                ),
                evaluation,
            )

        outcome = (
            ProtectedToolOutcome.DENIED
            if evaluation.status == _ACTION_REJECTED
            else ProtectedToolOutcome.BLOCKED
        )
        return (
            ProtectedToolResult(
                tool_name=self.tool_name,
                action_type=self.action_type,
                idempotency_key=idempotency_key,
                outcome=outcome,
                action_id=str(action.id),
                correlation_id=evaluation.correlation_id,
                idempotent_replay=action.idempotent_replay or evaluation.idempotent_replay,
                policy_decision=_policy_decision(evaluation),
                risk_level=_risk_level(evaluation),
                approval_required=False,
                approval_id=approval_id,
                approval_status=approval_status,
            ),
            evaluation,
        )

    def execute_authorized(
        self,
        *,
        pre_result: ProtectedToolResult,
        evaluation: Evaluation,
    ) -> ProtectedToolResult:
        """Execute an APPROVED action strictly through AgentGuard's execution controller."""
        if evaluation.status != _ACTION_APPROVED or pre_result.action_id is None:
            return pre_result

        try:
            execution = self._client.actions.execute(pre_result.action_id)
        except AgentGuardTransportError as exc:
            # Never retry or assume failure on transport timeout/connection drop.
            return pre_result.model_copy(
                update={
                    "outcome": ProtectedToolOutcome.UNKNOWN,
                    "execution_status": "UNKNOWN",
                    "error_code": exc.code,
                    "error_message": exc.message,
                }
            )
        except AgentGuardSDKError as exc:
            return pre_result.model_copy(
                update={
                    "outcome": ProtectedToolOutcome.BLOCKED,
                    "error_code": exc.code,
                    "error_message": exc.message,
                }
            )

        if execution.status in _ACTION_EXECUTED_STATUSES:
            outcome = ProtectedToolOutcome.EXECUTED
        elif execution.status in _ACTION_UNKNOWN_STATUSES:
            outcome = ProtectedToolOutcome.UNKNOWN
        elif execution.status in _ACTION_FAILED_STATUSES:
            outcome = ProtectedToolOutcome.FAILED
        else:
            outcome = ProtectedToolOutcome.BLOCKED

        return pre_result.model_copy(
            update={
                "outcome": outcome,
                "execution_id": str(execution.id),
                "execution_status": execution.status,
                "result": dict(execution.result or {}),
                "idempotent_replay": pre_result.idempotent_replay or execution.idempotent_replay,
                "error_code": (
                    execution.error.get("error_type") if isinstance(execution.error, dict) else None
                ),
            }
        )

    def invoke(
        self,
        *,
        requested_payload: dict[str, Any],
        idempotency_key: str,
        context: dict[str, Any] | None = None,
        correlation_id: str | None = None,
    ) -> ProtectedToolResult:
        """Submit -> evaluate -> execute ONLY if AgentGuard returned APPROVED."""
        pre_result, evaluation = self.submit_and_evaluate(
            requested_payload=requested_payload,
            idempotency_key=idempotency_key,
            context=context,
            correlation_id=correlation_id,
        )
        assert pre_result is not None
        if evaluation is None or evaluation.status != _ACTION_APPROVED:
            return pre_result
        return self.execute_authorized(pre_result=pre_result, evaluation=evaluation)
