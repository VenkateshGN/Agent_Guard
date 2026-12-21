"""ORM model for human approval requests and decisions."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ApprovalStatus
from app.db.base import (
    Base,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    enum_check_constraint,
    utc_now,
)

if TYPE_CHECKING:
    from app.db.models.action_request import ActionRequest


class Approval(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tracks human-in-the-loop approval history for an ActionRequest."""

    __tablename__ = "approvals"
    __table_args__ = (
        enum_check_constraint("status", ApprovalStatus),
        CheckConstraint(
            "decided_at IS NULL OR decided_at >= requested_at",
            name="decided_after_requested",
        ),
        CheckConstraint(
            "expires_at IS NULL OR expires_at > requested_at",
            name="expires_after_requested",
        ),
        # Partial unique index allows full history while preventing duplicate PENDING rows.
        Index(
            "uq_approvals_one_pending_per_action",
            "action_id",
            unique=True,
            postgresql_where=text("status = 'PENDING'"),
        ),
        Index("ix_approvals_action_status", "action_id", "status"),
    )

    action_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("action_requests.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ApprovalStatus.PENDING.value,
        server_default=text(f"'{ApprovalStatus.PENDING.value}'"),
        index=True,
    )
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approver_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    action: Mapped[ActionRequest] = relationship(back_populates="approvals")

    def __repr__(self) -> str:
        return (
            f"<Approval id={self.id!s} action_id={self.action_id!s} "
            f"status={self.status!r} approver_id={self.approver_id!r}>"
        )
