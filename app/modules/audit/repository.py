"""Append-only repository for AuditEvent records.

Security & compliance contract:
- This repository intentionally exposes ONLY insert and read operations.
- Update and delete operations are prohibited at the application layer.
- Callers must never pass raw API keys, Authorization headers, raw requested payloads,
  caller idempotency keys, or secrets in ``event_data`` or ``description``.
- Repository methods flush within the active session and do NOT commit independently.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.enums import AuditActorType
from app.db.models.audit_event import AuditEvent


class AuditRepository:
    """Append-only data-access layer for ``audit_events``."""

    def append(
        self,
        session: Session,
        *,
        event_type: str,
        actor_type: AuditActorType,
        description: str,
        correlation_id: str,
        actor_id: str | None = None,
        action_id: UUID | None = None,
        execution_id: UUID | None = None,
        agent_id: UUID | None = None,
        event_data: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Append a new immutable AuditEvent and flush without committing."""
        event = AuditEvent(
            action_id=action_id,
            execution_id=execution_id,
            agent_id=agent_id,
            event_type=event_type,
            actor_type=actor_type.value,
            actor_id=actor_id,
            description=description,
            event_data=dict(event_data) if event_data is not None else {},
            correlation_id=correlation_id,
        )
        session.add(event)
        session.flush()
        return event

    def list_for_action_and_agent(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> list[AuditEvent]:
        """Return audit events scoped to a specific action and owning agent."""
        stmt = (
            select(AuditEvent)
            .where(AuditEvent.action_id == action_id, AuditEvent.agent_id == agent_id)
            .order_by(AuditEvent.created_at.asc())
        )
        return list(session.execute(stmt).scalars().all())
