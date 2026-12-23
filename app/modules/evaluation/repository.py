"""Agent-scoped SQLAlchemy 2.0 repository for the Evaluation Orchestrator.

Repository methods flush only; transaction commit/rollback ownership stays in EvaluationService.
Every query strictly requires and filters by the authenticated ``agent_id``.
"""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.action_request import ActionRequest
from app.db.models.approval import Approval
from app.db.models.risk_assessment import RiskAssessment


class EvaluationRepository:
    """Data-access layer for locked action evaluation and scoped risk/approval persistence."""

    def get_action_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> ActionRequest | None:
        """Lock and return an ActionRequest owned by agent_id (SELECT ... FOR UPDATE)."""
        stmt = (
            select(ActionRequest)
            .where(ActionRequest.id == action_id, ActionRequest.agent_id == agent_id)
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
        """Fetch an ActionRequest strictly scoped to agent_id (read-only)."""
        stmt = select(ActionRequest).where(
            ActionRequest.id == action_id,
            ActionRequest.agent_id == agent_id,
        )
        return session.execute(stmt).scalar_one_or_none()

    def add_risk_assessment(
        self,
        session: Session,
        assessment: RiskAssessment,
    ) -> RiskAssessment:
        """Insert an immutable RiskAssessment and flush without committing."""
        session.add(assessment)
        session.flush()
        return assessment

    def add_approval(self, session: Session, approval: Approval) -> Approval:
        """Insert a PENDING Approval record and flush without committing."""
        session.add(approval)
        session.flush()
        return approval

    def get_latest_risk_assessment(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> RiskAssessment | None:
        """Return the most recent RiskAssessment for an agent-owned action."""
        stmt = (
            select(RiskAssessment)
            .join(ActionRequest, ActionRequest.id == RiskAssessment.action_id)
            .where(
                RiskAssessment.action_id == action_id,
                ActionRequest.agent_id == agent_id,
            )
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()

    def list_risk_assessments_for_agent(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> list[RiskAssessment]:
        """Return all historical RiskAssessments for an agent-owned action (newest first)."""
        stmt = (
            select(RiskAssessment)
            .join(ActionRequest, ActionRequest.id == RiskAssessment.action_id)
            .where(
                RiskAssessment.action_id == action_id,
                ActionRequest.agent_id == agent_id,
            )
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
        )
        return list(session.execute(stmt).scalars().all())

    def get_latest_approval(
        self,
        session: Session,
        *,
        action_id: UUID,
        agent_id: UUID,
    ) -> Approval | None:
        """Return the most recent Approval record for an agent-owned action."""
        stmt = (
            select(Approval)
            .join(ActionRequest, ActionRequest.id == Approval.action_id)
            .where(Approval.action_id == action_id, ActionRequest.agent_id == agent_id)
            .order_by(Approval.created_at.desc(), Approval.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()
