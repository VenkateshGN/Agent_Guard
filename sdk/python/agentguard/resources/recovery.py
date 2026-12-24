"""Agent-scoped recovery decision resource (never exposes reviewer-only mutation routes)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from uuid import UUID

from agentguard.models import RecoveryDecision, RecoveryDecisionList

if TYPE_CHECKING:
    from agentguard.client import AgentGuardClient


class RecoveryResource:
    """Create and inspect recovery decisions for executions owned by the authenticated agent."""

    def __init__(self, client: AgentGuardClient) -> None:
        self._client = client

    def create_decision(
        self,
        execution_id: UUID | str,
        *,
        recovery_action: str | None = None,
    ) -> RecoveryDecision:
        """Request evaluation & recording of a recovery decision (never executes recovery)."""
        body: dict[str, Any] = {}
        if recovery_action is not None:
            body["recovery_action"] = recovery_action
        data = self._client.request_json(
            "POST",
            f"/api/v1/executions/{execution_id}/recovery-decisions",
            json_body=body or None,
        )
        return RecoveryDecision.model_validate(data)

    def list_decisions(self, execution_id: UUID | str) -> RecoveryDecisionList:
        """List sanitized recovery decisions for an owning agent's execution."""
        data = self._client.request_json(
            "GET",
            f"/api/v1/executions/{execution_id}/recovery-decisions",
        )
        return RecoveryDecisionList.model_validate(data)

    def get_decision(self, decision_id: UUID | str) -> RecoveryDecision:
        """Retrieve a single sanitized recovery decision owned by the authenticated agent."""
        data = self._client.request_json("GET", f"/api/v1/recovery-decisions/{decision_id}")
        return RecoveryDecision.model_validate(data)
