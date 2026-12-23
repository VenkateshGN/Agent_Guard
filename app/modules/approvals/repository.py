"""SQLAlchemy 2.0 repository for the Human Approval Manager.

Transaction & locking invariants:
- Repository methods ONLY flush; commit/rollback ownership stays strictly in ApprovalService.
- Always lock ``ActionRequest`` FIRST, then ``Approval`` SECOND (matching Step 3E lock order).
- All list and latest-risk queries use deterministic ordering.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.enums import ActionState, ApprovalStatus
from app.db.models.action_request import ActionRequest
from app.db.models.approval import Approval
from app.db.models.risk_assessment import RiskAssessment


class ApprovalRepository:
    """Data-access layer for pending approval queries, row locking, and decision persistence."""

    def get_approval_action_id(
        self,
        session: Session,
        *,
        approval_id: UUID,
    ) -> UUID | None:
        """Non-locking lookup returning an approval's parent action_id, or None."""
        stmt = select(Approval.action_id).where(Approval.id == approval_id)
        return session.execute(stmt).scalar_one_or_none()

    def lock_action_for_update(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> ActionRequest | None:
        """Lock and return the parent ActionRequest row (lock order step 1)."""
        stmt = select(ActionRequest).where(ActionRequest.id == action_id).with_for_update()
        return session.execute(stmt).scalar_one_or_none()

    def lock_approval_for_update(
        self,
        session: Session,
        *,
        approval_id: UUID,
        action_id: UUID,
    ) -> Approval | None:
        """Lock and return an Approval scoped to its parent action_id (lock order step 2)."""
        stmt = (
            select(Approval)
            .where(Approval.id == approval_id, Approval.action_id == action_id)
            .with_for_update()
        )
        return session.execute(stmt).scalar_one_or_none()

    def get_latest_risk_assessment(
        self,
        session: Session,
        *,
        action_id: UUID,
    ) -> RiskAssessment | None:
        """Return the latest deterministic RiskAssessment for an action."""
        stmt = (
            select(RiskAssessment)
            .where(RiskAssessment.action_id == action_id)
            .order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc())
            .limit(1)
        )
        return session.execute(stmt).scalar_one_or_none()

    def list_pending_approvals(
        self,
        session: Session,
        *,
        now: datetime,
        limit: int,
        offset: int,
    ) -> tuple[list[tuple[Approval, ActionRequest, RiskAssessment | None]], int]:
        """Return active, non-expired PENDING approvals with latest risk and total count."""
        base_filter = (
            Approval.status == ApprovalStatus.PENDING.value,
            ActionRequest.status == ActionState.AWAITING_APPROVAL.value,
            or_(Approval.expires_at.is_(None), Approval.expires_at > now),
        )

        count_stmt = (
            select(func.count(Approval.id))
            .join(ActionRequest, ActionRequest.id == Approval.action_id)
            .where(*base_filter)
        )
        total = int(session.execute(count_stmt).scalar_one())

        latest_risk_subq = (
            select(RiskAssessment.id.label("risk_id"), RiskAssessment.action_id)
            .distinct(RiskAssessment.action_id)
            .order_by(
                RiskAssessment.action_id.asc(),
                RiskAssessment.created_at.desc(),
                RiskAssessment.id.desc(),
            )
            .subquery("latest_risk")
        )

        rows_stmt = (
            select(Approval, ActionRequest, RiskAssessment)
            .join(ActionRequest, ActionRequest.id == Approval.action_id)
            .outerjoin(latest_risk_subq, latest_risk_subq.c.action_id == ActionRequest.id)
            .outerjoin(RiskAssessment, RiskAssessment.id == latest_risk_subq.c.risk_id)
            .where(*base_filter)
            .order_by(
                Approval.expires_at.asc().nulls_last(),
                Approval.created_at.asc(),
                Approval.id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )
        rows = list(session.execute(rows_stmt).all())
        return [(row[0], row[1], row[2]) for row in rows], total

    def list_overdue_pending_pairs(
        self,
        session: Session,
        *,
        now: datetime,
        limit: int,
    ) -> list[tuple[UUID, UUID]]:
        """Return (action_id, approval_id) pairs for overdue PENDING approvals in lock order."""
        stmt = (
            select(Approval.action_id, Approval.id)
            .where(
                Approval.status == ApprovalStatus.PENDING.value,
                Approval.expires_at.is_not(None),
                Approval.expires_at <= now,
            )
            .order_by(Approval.action_id.asc(), Approval.id.asc())
            .limit(limit)
        )
        return [(row[0], row[1]) for row in session.execute(stmt).all()]

    def save_decision(
        self,
        session: Session,
        *,
        approval: Approval,
        action: ActionRequest,
    ) -> None:
        """Persist updated Approval and ActionRequest rows with flush only (no commit)."""
        session.add(approval)
        session.add(action)
        session.flush()
