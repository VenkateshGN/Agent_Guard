"""Read-only SQLAlchemy 2.0 repository for /api/v1/dashboard aggregations and listings.

Performance invariants:
- SQL-level aggregation for overview and per-agent statistics (never loads full tables).
- SQL-level pagination, filtering, and deterministic ordering across every list endpoint.
- Zero N+1 queries (uses JOINs and grouped subqueries).
- Strictly read-only (no add, flush, commit, update, or delete).
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    AuditActorType,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.approval import Approval
from app.db.models.audit_event import AuditEvent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.recovery_decision import RecoveryDecision
from app.db.models.risk_assessment import RiskAssessment


class DashboardRepository:
    """Strictly read-only SQL queries backing the administrative dashboard."""

    def get_overview_counts(self, session: Session) -> dict[str, int]:
        """Compute all dashboard overview counts via SQL aggregate queries."""
        agent_row = session.execute(
            select(
                func.count(Agent.id),
                func.coalesce(
                    func.sum(case((Agent.status == AgentStatus.ACTIVE.value, 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((Agent.status != AgentStatus.ACTIVE.value, 1), else_=0)), 0
                ),
            )
        ).one()

        action_row = session.execute(
            select(
                func.count(ActionRequest.id),
                func.coalesce(
                    func.sum(
                        case(
                            (ActionRequest.status == ActionState.AWAITING_APPROVAL.value, 1),
                            else_=0,
                        )
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case((ActionRequest.status == ActionState.APPROVED.value, 1), else_=0)
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case((ActionRequest.status == ActionState.REJECTED.value, 1), else_=0)
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case((ActionRequest.status == ActionState.EXECUTING.value, 1), else_=0)
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case((ActionRequest.status == ActionState.ESCALATED.value, 1), else_=0)
                    ),
                    0,
                ),
            )
        ).one()

        exec_row = session.execute(
            select(
                func.coalesce(
                    func.sum(
                        case((Execution.status == ExecutionState.SUCCEEDED.value, 1), else_=0)
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(case((Execution.status == ExecutionState.FAILED.value, 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((Execution.status == ExecutionState.UNKNOWN.value, 1), else_=0)),
                    0,
                ),
            )
        ).one()

        pending_recovery = int(
            session.execute(
                select(func.count(RecoveryDecision.id)).where(
                    RecoveryDecision.status == RecoveryDecisionStatus.PENDING.value
                )
            ).scalar_one()
        )

        return {
            "total_agents": int(agent_row[0]),
            "active_agents": int(agent_row[1]),
            "inactive_agents": int(agent_row[2]),
            "total_actions": int(action_row[0]),
            "actions_awaiting_approval": int(action_row[1]),
            "actions_approved": int(action_row[2]),
            "actions_rejected": int(action_row[3]),
            "actions_executing": int(action_row[4]),
            "actions_escalated": int(action_row[5]),
            "successful_executions": int(exec_row[0]),
            "failed_executions": int(exec_row[1]),
            "unknown_executions": int(exec_row[2]),
            "pending_recovery_decisions": pending_recovery,
        }

    def list_agents(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        search: str | None = None,
        status: AgentStatus | None = None,
        environment: AgentEnvironment | None = None,
    ) -> tuple[list[Agent], int]:
        conditions = []
        if search:
            conditions.append(Agent.name.ilike(f"%{search}%", escape="\\"))
        if status is not None:
            conditions.append(Agent.status == status.value)
        if environment is not None:
            conditions.append(Agent.environment == environment.value)

        total = int(session.execute(select(func.count(Agent.id)).where(*conditions)).scalar_one())
        rows = list(
            session.execute(
                select(Agent)
                .where(*conditions)
                .order_by(Agent.created_at.desc(), Agent.id.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return rows, total

    def get_agent_with_stats(
        self,
        session: Session,
        *,
        agent_id: UUID,
    ) -> tuple[Agent, dict[str, int]] | None:
        agent = session.get(Agent, agent_id)
        if agent is None:
            return None

        action_row = session.execute(
            select(
                func.count(ActionRequest.id),
                func.coalesce(
                    func.sum(
                        case(
                            (ActionRequest.status == ActionState.AWAITING_APPROVAL.value, 1),
                            else_=0,
                        )
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(
                        case((ActionRequest.status == ActionState.ESCALATED.value, 1), else_=0)
                    ),
                    0,
                ),
            ).where(ActionRequest.agent_id == agent_id)
        ).one()

        exec_row = session.execute(
            select(
                func.coalesce(
                    func.sum(
                        case((Execution.status == ExecutionState.SUCCEEDED.value, 1), else_=0)
                    ),
                    0,
                ),
                func.coalesce(
                    func.sum(case((Execution.status == ExecutionState.FAILED.value, 1), else_=0)), 0
                ),
                func.coalesce(
                    func.sum(case((Execution.status == ExecutionState.UNKNOWN.value, 1), else_=0)),
                    0,
                ),
            )
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(ActionRequest.agent_id == agent_id)
        ).one()

        pending_rec = int(
            session.execute(
                select(func.count(RecoveryDecision.id))
                .join(Execution, Execution.id == RecoveryDecision.execution_id)
                .join(ActionRequest, ActionRequest.id == Execution.action_id)
                .where(
                    ActionRequest.agent_id == agent_id,
                    RecoveryDecision.status == RecoveryDecisionStatus.PENDING.value,
                )
            ).scalar_one()
        )

        return agent, {
            "total_actions": int(action_row[0]),
            "actions_awaiting_approval": int(action_row[1]),
            "actions_escalated": int(action_row[2]),
            "successful_executions": int(exec_row[0]),
            "failed_executions": int(exec_row[1]),
            "unknown_executions": int(exec_row[2]),
            "pending_recovery_decisions": pending_rec,
        }

    def list_actions(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        agent_id: UUID | None = None,
        action_type: str | None = None,
        status: ActionState | None = None,
        correlation_id: str | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> tuple[list[tuple[ActionRequest, str]], int]:
        conditions = []
        if agent_id is not None:
            conditions.append(ActionRequest.agent_id == agent_id)
        if action_type:
            conditions.append(ActionRequest.action_type == action_type)
        if status is not None:
            conditions.append(ActionRequest.status == status.value)
        if correlation_id:
            conditions.append(
                ActionRequest.correlation_id.ilike(f"%{correlation_id}%", escape="\\")
            )
        if created_from is not None:
            conditions.append(ActionRequest.created_at >= created_from)
        if created_to is not None:
            conditions.append(ActionRequest.created_at <= created_to)

        total = int(
            session.execute(select(func.count(ActionRequest.id)).where(*conditions)).scalar_one()
        )
        rows = [
            (row[0], str(row[1]))
            for row in session.execute(
                select(ActionRequest, Agent.name)
                .join(Agent, Agent.id == ActionRequest.agent_id)
                .where(*conditions)
                .order_by(ActionRequest.created_at.desc(), ActionRequest.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
        ]
        return rows, total

    def get_action_detail_bundle(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> (
        tuple[
            ActionRequest,
            str,
            RiskAssessment | None,
            Approval | None,
            tuple[Execution, int] | None,
            list[AuditEvent],
        ]
        | None
    ):
        pair = session.execute(
            select(ActionRequest, Agent.name)
            .join(Agent, Agent.id == ActionRequest.agent_id)
            .where(ActionRequest.id == action_id)
        ).one_or_none()
        if pair is None:
            return None
        action, agent_name = pair[0], str(pair[1])

        risk = session.execute(
            select(RiskAssessment)
            .where(RiskAssessment.action_id == action.id)
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
            .limit(1)
        ).scalar_one_or_none()

        approval = session.execute(
            select(Approval)
            .where(Approval.action_id == action.id)
            .order_by(Approval.created_at.desc(), Approval.id.desc())
            .limit(1)
        ).scalar_one_or_none()

        exec_row = session.execute(
            select(Execution, func.count(ExecutionAttempt.id))
            .outerjoin(ExecutionAttempt, ExecutionAttempt.execution_id == Execution.id)
            .where(Execution.action_id == action.id)
            .group_by(Execution.id)
        ).one_or_none()
        exec_tuple = (exec_row[0], int(exec_row[1])) if exec_row is not None else None

        audits = list(
            session.execute(
                select(AuditEvent)
                .where(AuditEvent.action_id == action.id)
                .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
                .limit(50)
            )
            .scalars()
            .all()
        )
        return action, agent_name, risk, approval, exec_tuple, audits

    def list_approvals(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        status: ApprovalStatus | None = None,
        action_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> tuple[list[Approval], int]:
        conditions = []
        if status is not None:
            conditions.append(Approval.status == status.value)
        if action_id is not None:
            conditions.append(Approval.action_id == action_id)
        if created_from is not None:
            conditions.append(Approval.created_at >= created_from)
        if created_to is not None:
            conditions.append(Approval.created_at <= created_to)

        total = int(
            session.execute(select(func.count(Approval.id)).where(*conditions)).scalar_one()
        )
        rows = list(
            session.execute(
                select(Approval)
                .where(*conditions)
                .order_by(Approval.created_at.desc(), Approval.id.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return rows, total

    def list_executions(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        status: ExecutionState | None = None,
        agent_id: UUID | None = None,
        action_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> tuple[list[tuple[Execution, UUID, int]], int]:
        conditions = []
        if status is not None:
            conditions.append(Execution.status == status.value)
        if agent_id is not None:
            conditions.append(ActionRequest.agent_id == agent_id)
        if action_id is not None:
            conditions.append(Execution.action_id == action_id)
        if created_from is not None:
            conditions.append(Execution.created_at >= created_from)
        if created_to is not None:
            conditions.append(Execution.created_at <= created_to)

        total = int(
            session.execute(
                select(func.count(Execution.id))
                .join(ActionRequest, ActionRequest.id == Execution.action_id)
                .where(*conditions)
            ).scalar_one()
        )

        attempt_counts = (
            select(
                ExecutionAttempt.execution_id,
                func.count(ExecutionAttempt.id).label("attempt_count"),
            )
            .group_by(ExecutionAttempt.execution_id)
            .subquery()
        )

        rows = [
            (row[0], row[1], int(row[2]))
            for row in session.execute(
                select(
                    Execution,
                    ActionRequest.agent_id,
                    func.coalesce(attempt_counts.c.attempt_count, 0),
                )
                .join(ActionRequest, ActionRequest.id == Execution.action_id)
                .outerjoin(attempt_counts, attempt_counts.c.execution_id == Execution.id)
                .where(*conditions)
                .order_by(Execution.created_at.desc(), Execution.id.desc())
                .limit(limit)
                .offset(offset)
            ).all()
        ]
        return rows, total

    def get_execution_detail_bundle(
        self,
        session: Session,
        *,
        execution_id: UUID,
    ) -> (
        tuple[
            Execution,
            UUID,
            list[ExecutionAttempt],
            list[RecoveryDecision],
            list[AuditEvent],
        ]
        | None
    ):
        pair = session.execute(
            select(Execution, ActionRequest.agent_id)
            .join(ActionRequest, ActionRequest.id == Execution.action_id)
            .where(Execution.id == execution_id)
        ).one_or_none()
        if pair is None:
            return None
        execution, agent_id = pair[0], pair[1]

        attempts = list(
            session.execute(
                select(ExecutionAttempt)
                .where(ExecutionAttempt.execution_id == execution.id)
                .order_by(ExecutionAttempt.attempt_number.asc(), ExecutionAttempt.id.asc())
            )
            .scalars()
            .all()
        )
        decisions = list(
            session.execute(
                select(RecoveryDecision)
                .where(RecoveryDecision.execution_id == execution.id)
                .order_by(RecoveryDecision.created_at.desc(), RecoveryDecision.id.desc())
            )
            .scalars()
            .all()
        )
        audits = list(
            session.execute(
                select(AuditEvent)
                .where(AuditEvent.execution_id == execution.id)
                .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
                .limit(50)
            )
            .scalars()
            .all()
        )
        return execution, agent_id, attempts, decisions, audits

    def list_recovery_decisions(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        recovery_action: RecoveryAction | None = None,
        status: RecoveryDecisionStatus | None = None,
        execution_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> tuple[list[RecoveryDecision], int]:
        conditions = []
        if recovery_action is not None:
            conditions.append(RecoveryDecision.recovery_action == recovery_action.value)
        if status is not None:
            conditions.append(RecoveryDecision.status == status.value)
        if execution_id is not None:
            conditions.append(RecoveryDecision.execution_id == execution_id)
        if created_from is not None:
            conditions.append(RecoveryDecision.created_at >= created_from)
        if created_to is not None:
            conditions.append(RecoveryDecision.created_at <= created_to)

        total = int(
            session.execute(select(func.count(RecoveryDecision.id)).where(*conditions)).scalar_one()
        )
        rows = list(
            session.execute(
                select(RecoveryDecision)
                .where(*conditions)
                .order_by(RecoveryDecision.created_at.desc(), RecoveryDecision.id.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return rows, total

    def get_recovery_decision_detail(
        self,
        session: Session,
        *,
        decision_id: UUID,
    ) -> tuple[RecoveryDecision, UUID] | None:
        row = session.execute(
            select(RecoveryDecision, Execution.action_id)
            .join(Execution, Execution.id == RecoveryDecision.execution_id)
            .where(RecoveryDecision.id == decision_id)
        ).one_or_none()
        if row is None:
            return None
        return row[0], row[1]

    def list_audit_events(
        self,
        session: Session,
        *,
        limit: int,
        offset: int,
        event_type: str | None = None,
        actor_type: AuditActorType | None = None,
        action_id: UUID | None = None,
        execution_id: UUID | None = None,
        created_from: datetime | None = None,
        created_to: datetime | None = None,
    ) -> tuple[list[AuditEvent], int]:
        conditions = []
        if event_type:
            conditions.append(AuditEvent.event_type == event_type)
        if actor_type is not None:
            conditions.append(AuditEvent.actor_type == actor_type.value)
        if action_id is not None:
            conditions.append(AuditEvent.action_id == action_id)
        if execution_id is not None:
            conditions.append(AuditEvent.execution_id == execution_id)
        if created_from is not None:
            conditions.append(AuditEvent.created_at >= created_from)
        if created_to is not None:
            conditions.append(AuditEvent.created_at <= created_to)

        total = int(
            session.execute(select(func.count(AuditEvent.id)).where(*conditions)).scalar_one()
        )
        rows = list(
            session.execute(
                select(AuditEvent)
                .where(*conditions)
                .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
                .limit(limit)
                .offset(offset)
            )
            .scalars()
            .all()
        )
        return rows, total
