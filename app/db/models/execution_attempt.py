"""ORM model for individual external API attempts belonging to a logical Execution."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ExecutionAttemptStatus
from app.db.base import (
    Base,
    CreatedAtMixin,
    UUIDPrimaryKeyMixin,
    enum_check_constraint,
    utc_now,
)

if TYPE_CHECKING:
    from app.db.models.execution import Execution
    from app.db.models.recovery_decision import RecoveryDecision


class ExecutionAttempt(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Records one individual attempt of a logical Execution without overwriting history."""

    __tablename__ = "execution_attempts"
    __table_args__ = (
        UniqueConstraint(
            "execution_id",
            "attempt_number",
            name="uq_execution_attempts_execution_attempt_number",
        ),
        # Enables composite FK enforcement from recovery_decisions so attempt matches execution.
        UniqueConstraint(
            "execution_id",
            "id",
            name="uq_execution_attempts_execution_id_id",
        ),
        CheckConstraint("attempt_number >= 1", name="attempt_number_positive"),
        CheckConstraint(
            "completed_at IS NULL OR completed_at >= started_at",
            name="completed_after_started",
        ),
        enum_check_constraint("status", ExecutionAttemptStatus),
        Index("ix_execution_attempts_execution_status", "execution_id", "status"),
    )

    execution_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("executions.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ExecutionAttemptStatus.STARTED.value,
        server_default=text(f"'{ExecutionAttemptStatus.STARTED.value}'"),
        index=True,
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        server_default=func.now(),
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Never store authentication headers, API keys, or secrets in request/response metadata.
    request_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    response_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    error_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    external_reference: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)

    execution: Mapped[Execution] = relationship(back_populates="attempts")
    recovery_decisions: Mapped[list[RecoveryDecision]] = relationship(
        back_populates="execution_attempt",
        passive_deletes=True,
        overlaps="execution,recovery_decisions",
    )

    def __repr__(self) -> str:
        return (
            f"<ExecutionAttempt id={self.id!s} execution_id={self.execution_id!s} "
            f"attempt_number={self.attempt_number} status={self.status!r}>"
        )
