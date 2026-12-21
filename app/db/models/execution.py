"""ORM model for the single logical execution of an approved action request."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ExecutionState
from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.action_request import ActionRequest
    from app.db.models.audit_event import AuditEvent
    from app.db.models.execution_attempt import ExecutionAttempt
    from app.db.models.recovery_decision import RecoveryDecision


class Execution(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Tracks the single logical execution lifecycle for an ActionRequest.

    A timeout or uncertain response MUST transition to UNKNOWN rather than FAILED until
    outcome verification or reconciliation confirms the actual external state.

    Idempotency contract:
        `executions.idempotency_key` is generated and owned by AgentGuard (never copied
        verbatim from `action_requests.idempotency_key`). It must be globally unique across
        executions and remain stable across every retry of the same logical execution.
        The Week 4 Execution Controller will generate and propagate this key downstream.
    """

    __tablename__ = "executions"
    __table_args__ = (
        UniqueConstraint("action_id"),
        UniqueConstraint("idempotency_key"),
        enum_check_constraint("status", ExecutionState),
        CheckConstraint("char_length(idempotency_key) >= 1", name="idempotency_key_non_empty"),
        CheckConstraint(
            "completed_at IS NULL OR started_at IS NULL OR completed_at >= started_at",
            name="completed_after_started",
        ),
        CheckConstraint(
            "verified_at IS NULL OR started_at IS NULL OR verified_at >= started_at",
            name="verified_after_started",
        ),
        Index("ix_executions_status_created_at", "status", "created_at"),
        Index("ix_executions_verified_at", "verified_at"),
    )

    action_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("action_requests.id", ondelete="RESTRICT"),
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ExecutionState.CREATED.value,
        server_default=text(f"'{ExecutionState.CREATED.value}'"),
        index=True,
    )
    # AgentGuard-owned, globally unique outbound key (NOT copied from action_requests).
    # Remains stable across retries of this execution; generated in Week 4 Execution Controller.
    idempotency_key: Mapped[str] = mapped_column(String(255), nullable=False)
    external_reference: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    error: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )

    action: Mapped[ActionRequest] = relationship(back_populates="execution")
    attempts: Mapped[list[ExecutionAttempt]] = relationship(
        back_populates="execution",
        order_by="ExecutionAttempt.attempt_number",
        passive_deletes=True,
    )
    recovery_decisions: Mapped[list[RecoveryDecision]] = relationship(
        back_populates="execution",
        passive_deletes=True,
        overlaps="execution_attempt,recovery_decisions",
    )
    audit_events: Mapped[list[AuditEvent]] = relationship(
        back_populates="execution",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return (
            f"<Execution id={self.id!s} action_id={self.action_id!s} "
            f"status={self.status!r} external_reference={self.external_reference!r}>"
        )
