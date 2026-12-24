"""ORM model for failure diagnosis recovery decisions."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Text,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import RecoveryAction, RecoveryDecisionStatus
from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.execution import Execution
    from app.db.models.execution_attempt import ExecutionAttempt


class RecoveryDecision(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Records why a recovery strategy was selected after an execution failure or timeout."""

    __tablename__ = "recovery_decisions"
    __table_args__ = (
        # Guarantees a referenced execution_attempt belongs to the exact same execution_id.
        # Under PostgreSQL MATCH SIMPLE, NULL execution_attempt_id remains valid.
        ForeignKeyConstraint(
            ["execution_id", "execution_attempt_id"],
            ["execution_attempts.execution_id", "execution_attempts.id"],
            name="fk_recovery_decisions_execution_attempt_same_exec",
            ondelete="RESTRICT",
        ),
        enum_check_constraint("recovery_action", RecoveryAction),
        enum_check_constraint("status", RecoveryDecisionStatus),
        CheckConstraint(
            "decided_at IS NULL OR decided_at >= created_at",
            name="decided_after_created",
        ),
        Index(
            "uq_recovery_decisions_one_active_per_execution",
            "execution_id",
            unique=True,
            postgresql_where=text("status IN ('PENDING', 'APPROVED')"),
        ),
        Index("ix_recovery_decisions_execution_created", "execution_id", "created_at"),
    )

    execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("executions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    execution_attempt_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
        index=True,
    )
    recovery_action: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    # Records diagnostic context (e.g., why retry was allowed/denied, backoff, rule ID).
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=RecoveryDecisionStatus.PENDING.value,
        server_default=text(f"'{RecoveryDecisionStatus.PENDING.value}'"),
        index=True,
    )
    decided_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    execution: Mapped[Execution] = relationship(
        back_populates="recovery_decisions",
        overlaps="execution_attempt,recovery_decisions",
    )
    execution_attempt: Mapped[ExecutionAttempt | None] = relationship(
        back_populates="recovery_decisions",
        overlaps="execution,recovery_decisions",
    )

    def __repr__(self) -> str:
        return (
            f"<RecoveryDecision id={self.id!s} execution_id={self.execution_id!s} "
            f"recovery_action={self.recovery_action!r} status={self.status!r}>"
        )
