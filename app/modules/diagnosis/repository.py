"""Strictly read-only SQLAlchemy 2.0 repository for failure diagnosis."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.action_request import ActionRequest
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt


class DiagnosisRepository:
    """Read-only queries scoped to agent ownership (or operator reviewer scope)."""

    def get_execution_and_action_for_agent(
        self,
        session: Session,
        *,
        execution_id: UUID,
        agent_id: UUID,
    ) -> tuple[Execution, ActionRequest] | None:
        """Fetch (Execution, ActionRequest) strictly owned by ``agent_id`` (read-only)."""
        stmt = (
            select(Execution, ActionRequest)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(Execution.id == execution_id, ActionRequest.agent_id == agent_id)
        )
        row = session.execute(stmt).one_or_none()
        if row is None:
            return None
        return row[0], row[1]

    def get_execution_and_action(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> tuple[Execution, ActionRequest] | None:
        """Fetch (Execution, ActionRequest) for reviewer/operator scope (read-only)."""
        stmt = (
            select(Execution, ActionRequest)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(Execution.id == execution_id)
        )
        row = session.execute(stmt).one_or_none()
        if row is None:
            return None
        return row[0], row[1]

    def list_attempts_for_execution(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> list[ExecutionAttempt]:
        """Return all immutable ExecutionAttempts ordered by attempt_number ASC."""
        stmt = (
            select(ExecutionAttempt)
            .where(ExecutionAttempt.execution_id == execution_id)
            .order_by(ExecutionAttempt.attempt_number.asc(), ExecutionAttempt.id.asc())
        )
        return list(session.execute(stmt).scalars().all())

    def list_audit_events_for_execution(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> list[AuditEvent]:
        """Return append-only AuditEvents associated with ``execution_id`` chronologically."""
        stmt = (
            select(AuditEvent)
            .where(AuditEvent.execution_id == execution_id)
            .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
        )
        return list(session.execute(stmt).scalars().all())
