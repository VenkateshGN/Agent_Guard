"""SQLAlchemy 2.0 repository for RecoveryDecisionService (Step 5E).

Invariants:
- Flush-only: transaction commit/rollback ownership stays in RecoveryDecisionService.
- Canonical lock order: ActionRequest -> Approval -> Execution -> Attempt -> RecoveryDecision.
- Every agent-facing read query strictly filters by ``ActionRequest.agent_id``.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.approval import Approval
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.recovery_decision import RecoveryDecision
from app.db.models.risk_assessment import RiskAssessment


class RecoveryDecisionRepository:
    """Data-access layer for RecoveryDecision lifecycle and canonical locking."""

    def get_execution_action_id(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> UUID | None:
        """Non-locking lookup returning an execution's parent action_id, or None."""
        stmt = select(Execution.action_id).where(Execution.id == execution_id)
        return session.execute(stmt).scalar_one_or_none()

    def get_decision_recovery_action(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> str | None:
        """Non-locking lookup returning a RecoveryDecision's immutable recovery_action, or None."""
        stmt = select(RecoveryDecision.recovery_action).where(RecoveryDecision.id == decision_id)
        return session.execute(stmt).scalar_one_or_none()

    def get_decision_parent_ids(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> tuple[UUID, UUID] | None:
        """Non-locking lookup returning (action_id, execution_id) for canonical locking."""
        stmt = (
            select(Execution.action_id, RecoveryDecision.execution_id)
            .join(Execution, Execution.id == RecoveryDecision.execution_id)
            .where(RecoveryDecision.id == decision_id)
        )
        row = session.execute(stmt).one_or_none()
        if row is None:
            return None
        return row[0], row[1]

    def lock_action_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID | None = None,
    ) -> ActionRequest | None:
        """Lock ActionRequest (canonical lock step 1)."""
        stmt = select(ActionRequest).where(ActionRequest.id == action_id)
        if agent_id is not None:
            stmt = stmt.where(ActionRequest.agent_id == agent_id)
        return session.execute(stmt.with_for_update()).scalar_one_or_none()

    def lock_latest_approval_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> Approval | None:
        """Lock the latest Approval for action_id, if any (canonical lock step 2)."""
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
        """Lock Execution scoped to action_id (canonical lock step 3)."""
        stmt = (
            select(Execution)
            .where(Execution.id == execution_id, Execution.action_id == action_id)
            .with_for_update()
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

    def lock_attempt_for_update(
        self,
        session: Session,
        *,
        attempt_id: UUID,
        execution_id: UUID,
    ) -> ExecutionAttempt | None:
        """Lock one ExecutionAttempt scoped to execution_id (canonical lock step 4)."""
        stmt = (
            select(ExecutionAttempt)
            .where(ExecutionAttempt.id == attempt_id, ExecutionAttempt.execution_id == execution_id)
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def lock_decision_for_update(
        self,
        session: Session,
        *,
        decision_id: UUID,
        execution_id: UUID,
    ) -> RecoveryDecision | None:
        """Lock RecoveryDecision scoped to execution_id (canonical lock step 5)."""
        stmt = (
            select(RecoveryDecision)
            .where(
                RecoveryDecision.id == decision_id,
                RecoveryDecision.execution_id == execution_id,
            )
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_agent(self, session: Session, *, agent_id: UUID) -> Agent | None:
        """Load Agent by id."""
        return session.get(Agent, agent_id)

    def get_latest_risk_assessment(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> RiskAssessment | None:
        """Return latest persisted RiskAssessment for action_id."""
        stmt = (
            select(RiskAssessment)
            .where(RiskAssessment.action_id == action_id)
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()

    def list_audit_events_for_execution(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> list[AuditEvent]:
        """Return append-only AuditEvents for execution_id chronologically."""
        stmt = (
            select(AuditEvent)
            .where(AuditEvent.execution_id == execution_id)
            .order_by(AuditEvent.created_at.asc(), AuditEvent.id.asc())
        )
        return list(session.execute(stmt).scalars().all())

    def get_decision_for_agent(
        self,
        session: Session,
        *,
        decision_id: UUID,
        agent_id: UUID,
    ) -> tuple[RecoveryDecision, Execution, ActionRequest] | None:
        """Read-only fetch of a RecoveryDecision strictly scoped to agent_id."""
        stmt = (
            select(RecoveryDecision, Execution, ActionRequest)
            .join(Execution, Execution.id == RecoveryDecision.execution_id)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(RecoveryDecision.id == decision_id, ActionRequest.agent_id == agent_id)
        )
        row = session.execute(stmt).one_or_none()
        if row is None:
            return None
        return row[0], row[1], row[2]

    def get_decision_for_reviewer(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> tuple[RecoveryDecision, Execution, ActionRequest] | None:
        """Read-only fetch of a RecoveryDecision for reviewer scope."""
        stmt = (
            select(RecoveryDecision, Execution, ActionRequest)
            .join(Execution, Execution.id == RecoveryDecision.execution_id)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(RecoveryDecision.id == decision_id)
        )
        row = session.execute(stmt).one_or_none()
        if row is None:
            return None
        return row[0], row[1], row[2]

    def list_decisions_for_execution(
        self,
        session: Session,
        *,
        execution_id: UUID,
        agent_id: UUID | None = None,
    ) -> tuple[Execution, ActionRequest, list[RecoveryDecision]] | None:
        """Read-only fetch of ordered RecoveryDecisions for an execution."""
        exec_stmt = (
            select(Execution, ActionRequest)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(Execution.id == execution_id)
        )
        if agent_id is not None:
            exec_stmt = exec_stmt.where(ActionRequest.agent_id == agent_id)
        pair = session.execute(exec_stmt).one_or_none()
        if pair is None:
            return None
        execution, action = pair[0], pair[1]
        decisions = list(
            session.execute(
                select(RecoveryDecision)
                .where(RecoveryDecision.execution_id == execution.id)
                .order_by(RecoveryDecision.created_at.desc(), RecoveryDecision.id.desc())
            )
            .scalars()
            .all()
        )
        return execution, action, decisions

    def add_decision(self, session: Session, decision: RecoveryDecision) -> None:
        """Insert a new RecoveryDecision and flush (no commit)."""
        session.add(decision)
        session.flush()

    def save_decision(self, session: Session, decision: RecoveryDecision) -> None:
        """Flush lifecycle changes on RecoveryDecision (no commit)."""
        session.add(decision)
        session.flush()

    def save_execution_and_action(
        self,
        session: Session,
        *,
        execution: Execution,
        action: ActionRequest,
    ) -> None:
        """Flush updated Execution and ActionRequest (no commit)."""
        session.add(execution)
        session.add(action)
        session.flush()

    def add_attempt_and_update(
        self,
        session: Session,
        *,
        attempt: ExecutionAttempt,
        execution: Execution,
        action: ActionRequest,
    ) -> None:
        """Flush new ExecutionAttempt plus Execution/Action updates (no commit)."""
        session.add(attempt)
        session.add(execution)
        session.add(action)
        session.flush()

    def save_retry_finalization(
        self,
        session: Session,
        *,
        attempt: ExecutionAttempt,
        execution: Execution,
        action: ActionRequest,
        decision: RecoveryDecision,
    ) -> None:
        """Flush finalized retry attempt, execution, action, and decision (no commit)."""
        session.add(attempt)
        session.add(execution)
        session.add(action)
        session.add(decision)
        session.flush()
