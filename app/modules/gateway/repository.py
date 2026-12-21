"""Scoped SQLAlchemy 2.0 repository for the Agent Integration Gateway.

Every ActionRequest query strictly requires and filters by the authenticated ``agent_id``.
Repository methods flush only; transaction commit/rollback ownership stays in the service layer
(or explicitly in the auth dependency for ``last_used_at``).
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.core.enums import ActionState
from app.db.models.action_request import ActionRequest
from app.db.models.agent_api_key import AgentAPIKey


class GatewayRepository:
    """Data-access layer for API key lookup and agent-scoped ActionRequest operations."""

    def find_api_keys_by_prefix(self, session: Session, key_prefix: str) -> list[AgentAPIKey]:
        """Return all candidate AgentAPIKey rows matching a 16-char lookup prefix."""
        stmt = (
            select(AgentAPIKey)
            .options(joinedload(AgentAPIKey.agent))
            .where(AgentAPIKey.key_prefix == key_prefix)
        )
        return list(session.execute(stmt).scalars().all())

    def touch_api_key_last_used(
        self,
        session: Session,
        api_key: AgentAPIKey,
        used_at: datetime,
    ) -> None:
        """Update last_used_at on an authenticated API key and flush."""
        api_key.last_used_at = used_at
        session.add(api_key)
        session.flush()

    def get_action_by_idempotency_key(
        self,
        session: Session,
        *,
        agent_id: UUID,
        idempotency_key: str,
    ) -> ActionRequest | None:
        """Fetch an ActionRequest scoped strictly to (agent_id, idempotency_key)."""
        stmt = select(ActionRequest).where(
            ActionRequest.agent_id == agent_id,
            ActionRequest.idempotency_key == idempotency_key,
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_action_by_id_for_agent(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> ActionRequest | None:
        """Fetch a single ActionRequest only if it belongs to the given agent."""
        stmt = select(ActionRequest).where(
            ActionRequest.id == action_id,
            ActionRequest.agent_id == agent_id,
        )
        return session.execute(stmt).scalar_one_or_none()

    def list_actions_for_agent(
        self,
        session: Session,
        *,
        agent_id: UUID,
        limit: int,
        offset: int,
        status: ActionState | None = None,
        action_type: str | None = None,
        correlation_id: str | None = None,
    ) -> tuple[list[ActionRequest], int]:
        """List paginated ActionRequests owned by agent_id with optional filters."""
        filters = [ActionRequest.agent_id == agent_id]
        if status is not None:
            filters.append(ActionRequest.status == status.value)
        if action_type is not None:
            filters.append(ActionRequest.action_type == action_type)
        if correlation_id is not None:
            filters.append(ActionRequest.correlation_id == correlation_id)

        count_stmt = select(func.count()).select_from(ActionRequest).where(*filters)
        total = int(session.execute(count_stmt).scalar_one())

        items_stmt = (
            select(ActionRequest)
            .where(*filters)
            .order_by(ActionRequest.created_at.desc(), ActionRequest.id.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list(session.execute(items_stmt).scalars().all())
        return items, total

    def add_action_request(self, session: Session, action: ActionRequest) -> ActionRequest:
        """Insert a new ActionRequest and flush without committing."""
        session.add(action)
        session.flush()
        return action
