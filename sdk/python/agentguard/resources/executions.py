"""Execution listing and failure diagnosis resource for authenticated agents."""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from agentguard.models import Diagnosis, ExecutionList

if TYPE_CHECKING:
    from agentguard.client import AgentGuardClient


class ExecutionsResource:
    """Agent-scoped execution listing and read-only failure diagnosis."""

    def __init__(self, client: AgentGuardClient) -> None:
        self._client = client

    def list(self, *, limit: int = 50, offset: int = 0) -> ExecutionList:
        """List paginated logical Executions owned by the authenticated agent."""
        data = self._client.request_json(
            "GET",
            "/api/v1/executions",
            params={"limit": limit, "offset": offset},
        )
        return ExecutionList.model_validate(data)

    def get_diagnosis(self, execution_id: UUID | str) -> Diagnosis:
        """Retrieve read-only deterministic failure diagnosis for an owning agent's execution."""
        data = self._client.request_json("GET", f"/api/v1/executions/{execution_id}/diagnosis")
        return Diagnosis.model_validate(data)
