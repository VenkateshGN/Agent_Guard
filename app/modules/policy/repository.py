"""Read-only SQLAlchemy 2.0 repository for loading active policies assigned to an agent."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import PolicyStatus
from app.db.models.agent import Agent
from app.db.models.agent_permission import AgentPermission
from app.db.models.policy import Policy


class PolicyRepository:
    """Strictly read-only, agent-scoped policy lookup (zero writes, zero N+1 queries)."""

    def list_active_policies_for_agent(
        self,
        session: Session,
        *,
        agent_id: UUID,
    ) -> list[Policy]:
        """Return ACTIVE policies actively assigned to agent_id in deterministic priority order."""
        stmt = (
            select(Policy)
            .join(AgentPermission, AgentPermission.policy_id == Policy.id)
            .join(Agent, Agent.id == AgentPermission.agent_id)
            .where(
                Agent.id == agent_id,
                AgentPermission.agent_id == agent_id,
                AgentPermission.is_active.is_(True),
                Policy.status == PolicyStatus.ACTIVE.value,
            )
            .order_by(Policy.priority.asc(), Policy.version.desc(), Policy.id.asc())
        )
        return list(session.execute(stmt).scalars().all())
