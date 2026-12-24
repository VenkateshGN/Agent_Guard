"""Agent identity resource backed by GET /api/v1/agents/me."""

from __future__ import annotations

from typing import TYPE_CHECKING

from agentguard.models import AgentIdentity

if TYPE_CHECKING:
    from agentguard.client import AgentGuardClient


class AgentsResource:
    """Operations for querying the authenticated agent's identity."""

    def __init__(self, client: AgentGuardClient) -> None:
        self._client = client

    def me(self) -> AgentIdentity:
        """Return safe identity metadata for the authenticated agent."""
        data = self._client.request_json("GET", "/api/v1/agents/me")
        return AgentIdentity.model_validate(data)
