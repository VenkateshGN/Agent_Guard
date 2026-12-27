"""Agent-scoped SQLAlchemy 2.0 repository for the Execution Controller.

Invariants:
- Repository methods flush only; transaction commit/rollback ownership stays in ExecutionService.
- Canonical lock order: ActionRequest -> Approval -> Execution -> ExecutionAttempt.
- Every agent-facing read query strictly filters by the authenticated ``agent_id``.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from uuid import UUID

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.core.enums import ExecutionAttemptStatus, ExecutionState
from app.db.models.action_request import ActionRequest
from app.db.models.approval import Approval
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.recovery_decision import RecoveryDecision


class ExecutionRepository:
    """Data-access layer for logical Executions and immutable ExecutionAttempts."""

    def lock_action_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> ActionRequest | None:
        """Lock and return an ActionRequest owned by agent_id (lock order step 1)."""
        stmt = (
            select(ActionRequest)
            .where(ActionRequest.id == action_id, ActionRequest.agent_id == agent_id)
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def lock_latest_approval_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> Approval | None:
        """Lock and return the latest Approval row for action_id, if any (lock order step 2)."""
        stmt = (
            select(Approval)
            .where(Approval.action_id == action_id)
            .order_by(Approval.created_at.desc(), Approval.id.desc())
            .limit(1)
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def lock_execution_for_update(
        self,
        session: Session,
        *,
        execution_id: UUID,
        action_id: UUID,
    ) -> Execution | None:
        """Lock and return an Execution scoped to action_id (lock order step 3)."""
        stmt = (
            select(Execution)
            .where(Execution.id == execution_id, Execution.action_id == action_id)
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def lock_attempt_for_update(
        self,
        session: Session,
        *,
        attempt_id: UUID,
        execution_id: UUID,
    ) -> ExecutionAttempt | None:
        """Lock and return an ExecutionAttempt scoped to execution_id (lock order step 4)."""
        stmt = (
            select(ExecutionAttempt)
            .where(ExecutionAttempt.id == attempt_id, ExecutionAttempt.execution_id == execution_id)
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_action_for_agent(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> ActionRequest | None:
        """Read-only fetch of an ActionRequest strictly scoped to agent_id."""
        stmt = select(ActionRequest).where(
            ActionRequest.id == action_id,
            ActionRequest.agent_id == agent_id,
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_execution_by_action_for_agent(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> Execution | None:
        """Return the logical Execution for an agent-owned action, or None."""
        stmt = (
            select(Execution)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(Execution.action_id == action_id, ActionRequest.agent_id == agent_id)
        )
        return session.execute(stmt).scalar_one_or_none()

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
            .order_by(ExecutionAttempt.attempt_number.asc())
        )
        return list(session.execute(stmt).scalars().all())

    def list_executions_for_agent(
        self,
        session: Session,
        *,
        agent_id: UUID,
        limit: int,
        offset: int,
    ) -> tuple[list[tuple[Execution, str]], int]:
        """Return paginated (Execution, action.correlation_id) rows owned by agent_id."""
        count_stmt = (
            select(func.count(Execution.id))
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(ActionRequest.agent_id == agent_id)
        )
        total = int(session.execute(count_stmt).scalar_one())

        rows_stmt = (
            select(Execution, ActionRequest.correlation_id)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(ActionRequest.agent_id == agent_id)
            .order_by(Execution.created_at.desc(), Execution.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = [(row[0], str(row[1])) for row in session.execute(rows_stmt).all()]
        return rows, total

    def add_execution_and_attempt(
        self,
        session: Session,
        *,
        execution: Execution,
        attempt: ExecutionAttempt,
        action: ActionRequest,
    ) -> None:
        """Insert Execution + Attempt and persist ActionRequest update with flush only."""
        session.add(execution)
        session.flush()
        session.add(attempt)
        session.add(action)
        session.flush()

    def save_finalization(
        self,
        session: Session,
        *,
        execution: Execution,
        attempt: ExecutionAttempt,
        action: ActionRequest,
    ) -> None:
        """Flush finalized Attempt, Execution, and ActionRequest updates (no commit)."""
        session.add(attempt)
        session.add(execution)
        session.add(action)
        session.flush()

    def get_execution_action_id(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> UUID | None:
        """Non-locking lookup returning an execution's parent action_id, or None."""
        stmt = select(Execution.action_id).where(Execution.id == execution_id)
        return session.execute(stmt).scalar_one_or_none()

    def lock_action_by_id_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> ActionRequest | None:
        """Operator-scoped ActionRequest lock (lock order step 1; no agent filter)."""
        stmt = select(ActionRequest).where(ActionRequest.id == action_id).with_for_update()
        return session.execute(stmt).scalar_one_or_none()

    def list_stale_started_attempts(
        self,
        session: Session,
        *,
        cutoff: datetime,
        limit: int,
        adapter_cutoffs: Mapping[str, datetime] | None = None,
    ) -> list[tuple[UUID, UUID, UUID]]:
        """Return (action_id, execution_id, attempt_id) for stale STARTED attempts.

        Pushes per-adapter staleness cutoffs into PostgreSQL against JSONB
        ``request_metadata['adapter']`` before ``LIMIT`` and orders oldest-first so
        non-stale default/long-timeout attempts cannot starve shorter-timeout attempts.
        """
        if adapter_cutoffs:
            adapter_expr = ExecutionAttempt.request_metadata["adapter"].astext
            cutoff_expr = case(
                *(
                    (adapter_expr == name, adapter_cutoff)
                    for name, adapter_cutoff in adapter_cutoffs.items()
                ),
                else_=cutoff,
            )
        else:
            cutoff_expr = cutoff

        stmt = (
            select(Execution.action_id, ExecutionAttempt.execution_id, ExecutionAttempt.id)
            .join(Execution, Execution.id == ExecutionAttempt.execution_id)
            .where(
                ExecutionAttempt.status == ExecutionAttemptStatus.STARTED.value,
                ExecutionAttempt.started_at < cutoff_expr,
            )
            .order_by(
                ExecutionAttempt.started_at.asc(),
                ExecutionAttempt.execution_id.asc(),
                ExecutionAttempt.id.asc(),
            )
            .limit(limit)
        )
        return [(row[0], row[1], row[2]) for row in session.execute(stmt).all()]

    def list_reconcilable_executions(
        self,
        session: Session,
        *,
        stale_reconciling_cutoff: datetime,
        limit: int,
    ) -> list[tuple[UUID, UUID]]:
        """Return (action_id, execution_id) for UNKNOWN or stale RECONCILING executions."""
        stmt = (
            select(Execution.action_id, Execution.id)
            .where(
                or_(
                    Execution.status == ExecutionState.UNKNOWN.value,
                    (
                        (Execution.status == ExecutionState.RECONCILING.value)
                        & (Execution.updated_at < stale_reconciling_cutoff)
                    ),
                )
            )
            .order_by(Execution.action_id.asc(), Execution.id.asc())
            .limit(limit)
        )
        return [(row[0], row[1]) for row in session.execute(stmt).all()]

    def count_audit_events_by_type(
        self,
        session: Session,
        *,
        execution_id: UUID,
        event_type: str,
    ) -> int:
        """Count append-only audit events of a given type for one execution."""
        stmt = select(func.count(AuditEvent.id)).where(
            AuditEvent.execution_id == execution_id,
            AuditEvent.event_type == event_type,
        )
        return int(session.execute(stmt).scalar_one())

    def get_latest_audit_event_by_type(
        self,
        session: Session,
        *,
        execution_id: UUID,
        event_type: str,
    ) -> AuditEvent | None:
        """Return the most recent audit event of a given type for one execution."""
        stmt = (
            select(AuditEvent)
            .where(
                AuditEvent.execution_id == execution_id,
                AuditEvent.event_type == event_type,
            )
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_latest_audit_event_by_types(
        self,
        session: Session,
        *,
        execution_id: UUID,
        event_types: tuple[str, ...],
    ) -> AuditEvent | None:
        """Return the most recent audit event matching any type in ``event_types``."""
        stmt = (
            select(AuditEvent)
            .where(
                AuditEvent.execution_id == execution_id,
                AuditEvent.event_type.in_(event_types),
            )
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_terminal_event_for_claim(
        self,
        session: Session,
        *,
        execution_id: UUID,
        event_types: tuple[str, ...],
        claim_token: str,
    ) -> AuditEvent | None:
        """Return the terminal audit event matching a specific claim_token, if any."""
        stmt = (
            select(AuditEvent)
            .where(
                AuditEvent.execution_id == execution_id,
                AuditEvent.event_type.in_(event_types),
                AuditEvent.event_data["claim_token"].astext == claim_token,
            )
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()

    def lock_attempts_for_update(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> list[ExecutionAttempt]:
        """Lock all ExecutionAttempts ordered deterministically (canonical lock step 4)."""
        stmt = (
            select(ExecutionAttempt)
            .where(ExecutionAttempt.execution_id == execution_id)
            .order_by(ExecutionAttempt.attempt_number.asc(), ExecutionAttempt.id.asc())
            .with_for_update()
        )
        return list(session.execute(stmt).scalars().all())

    def lock_recovery_decision_for_update(
        self,
        session: Session,
        *,
        decision_id: UUID,
        execution_id: UUID,
    ) -> RecoveryDecision | None:
        """Lock a RecoveryDecision scoped to execution_id (canonical lock step 5)."""
        stmt = (
            select(RecoveryDecision)
            .where(
                RecoveryDecision.id == decision_id,
                RecoveryDecision.execution_id == execution_id,
            )
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def save_recovery_decision(
        self,
        session: Session,
        *,
        decision: RecoveryDecision,
    ) -> None:
        """Flush RecoveryDecision lifecycle update (no commit)."""
        session.add(decision)
        session.flush()

    def save_execution_and_action(
        self,
        session: Session,
        *,
        execution: Execution,
        action: ActionRequest,
    ) -> None:
        """Flush updated Execution and ActionRequest rows (no commit)."""
        session.add(execution)
        session.add(action)
        session.flush()
