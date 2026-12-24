"""Action lifecycle resource backed by AgentGuard's existing /api/v1/actions endpoints."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from uuid import UUID

from agentguard.config import validate_idempotency_key
from agentguard.models import (
    Action,
    ActionDetail,
    ActionList,
    ApprovalSummary,
    Evaluation,
    Execution,
    ExecutionAttemptList,
    RiskAssessmentList,
)

if TYPE_CHECKING:
    from agentguard.client import AgentGuardClient


class ActionsResource:
    """Submit, inspect, evaluate, and execute actions owned by the authenticated agent."""

    def __init__(self, client: AgentGuardClient) -> None:
        self._client = client

    def submit(
        self,
        *,
        action_type: str,
        name: str,
        idempotency_key: str,
        requested_payload: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
        description: str | None = None,
        correlation_id: str | None = None,
    ) -> Action:
        """Submit an action request using an explicit caller-owned ``idempotency_key``.

        The SDK never regenerates ``idempotency_key`` and never blindly retries on failure.
        HTTP 200/201 means AgentGuard accepted the action request for intake — NOT that the
        external operation has executed or succeeded.
        """
        validated_key = validate_idempotency_key(idempotency_key)
        headers: dict[str, str] = {"Idempotency-Key": validated_key}
        if correlation_id is not None:
            headers["X-Correlation-ID"] = correlation_id
        body: dict[str, Any] = {
            "action_type": action_type,
            "name": name,
            "requested_payload": dict(requested_payload) if requested_payload is not None else {},
            "context": dict(context) if context is not None else {},
        }
        if description is not None:
            body["description"] = description
        data = self._client.request_json("POST", "/api/v1/actions", json_body=body, headers=headers)
        return Action.model_validate(data)

    def get(self, action_id: UUID | str) -> ActionDetail:
        """Retrieve a single action owned by the authenticated agent."""
        data = self._client.request_json("GET", f"/api/v1/actions/{action_id}")
        return ActionDetail.model_validate(data)

    def list(
        self,
        *,
        limit: int = 20,
        offset: int = 0,
        status: str | None = None,
        action_type: str | None = None,
        correlation_id: str | None = None,
    ) -> ActionList:
        """List paginated actions owned by the authenticated agent."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if status is not None:
            params["status"] = status
        if action_type is not None:
            params["action_type"] = action_type
        if correlation_id is not None:
            params["correlation_id"] = correlation_id
        data = self._client.request_json("GET", "/api/v1/actions", params=params)
        return ActionList.model_validate(data)

    def evaluate(self, action_id: UUID | str) -> Evaluation:
        """Trigger deterministic Safety -> Policy -> Risk evaluation on a RECEIVED action."""
        data = self._client.request_json("POST", f"/api/v1/actions/{action_id}/evaluate")
        return Evaluation.model_validate(data)

    def get_evaluation(self, action_id: UUID | str) -> Evaluation:
        """Retrieve the persisted evaluation summary for an action."""
        data = self._client.request_json("GET", f"/api/v1/actions/{action_id}/evaluation")
        return Evaluation.model_validate(data)

    def get_approval(self, action_id: UUID | str) -> ApprovalSummary | None:
        """Return latest approval info embedded in ``GET /api/v1/actions/{action_id}/evaluation``.

        AgentGuard does not expose a separate agent-scoped ``GET /approvals`` endpoint;
        approval state is retrieved through the action's evaluation summary.
        """
        return self.get_evaluation(action_id).approval

    def list_risk_assessments(self, action_id: UUID | str) -> RiskAssessmentList:
        """List historical risk assessments for an owning agent's action."""
        data = self._client.request_json("GET", f"/api/v1/actions/{action_id}/risk-assessments")
        return RiskAssessmentList.model_validate(data)

    def execute(self, action_id: UUID | str) -> Execution:
        """Request execution of an APPROVED action owned by the authenticated agent."""
        data = self._client.request_json("POST", f"/api/v1/actions/{action_id}/execute")
        return Execution.model_validate(data)

    def get_execution(self, action_id: UUID | str) -> Execution:
        """Retrieve the single logical Execution for an owning agent's action."""
        data = self._client.request_json("GET", f"/api/v1/actions/{action_id}/execution")
        return Execution.model_validate(data)

    def list_execution_attempts(self, action_id: UUID | str) -> ExecutionAttemptList:
        """List immutable ExecutionAttempts for an owning agent's action."""
        data = self._client.request_json("GET", f"/api/v1/actions/{action_id}/execution/attempts")
        return ExecutionAttemptList.model_validate(data)
