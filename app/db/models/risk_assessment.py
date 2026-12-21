"""ORM model for historical risk assessments performed on action requests."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, Text, Uuid, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import RiskLevel
from app.db.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.action_request import ActionRequest


class RiskAssessment(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Stores an immutable explainable risk evaluation (0-100) for an ActionRequest."""

    __tablename__ = "risk_assessments"
    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="risk_score_range"),
        CheckConstraint(
            "evaluated_policy_version IS NULL OR evaluated_policy_version >= 1",
            name="policy_version_positive",
        ),
        enum_check_constraint("risk_level", RiskLevel),
        Index("ix_risk_assessments_action_created", "action_id", "created_at"),
        Index("ix_risk_assessments_risk_score", "risk_score"),
    )

    action_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("action_requests.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    factors: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    evaluated_policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    action: Mapped[ActionRequest] = relationship(back_populates="risk_assessments")

    def __repr__(self) -> str:
        return (
            f"<RiskAssessment id={self.id!s} action_id={self.action_id!s} "
            f"risk_score={self.risk_score} risk_level={self.risk_level!r}>"
        )
