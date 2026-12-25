"""ORM model for durable PostgreSQL-backed background scheduler jobs (Week 7 Step 7F)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.enums import BackgroundJobStatus, BackgroundJobType
from app.db.base import (
    Base,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    enum_check_constraint,
    utc_now,
)


class BackgroundJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Durable background job record referencing existing AgentGuard entities only.

    Invariants:
    - Never stores credentials, raw API keys, payloads, or executable/serialized objects.
    - Deduplication enforces at most one active job (PENDING, RUNNING, RETRY_WAIT) per logical
      ``dedup_key``.
    - ``claim_generation`` increments monotonically on every claim/reclaim so stale workers
      cannot overwrite state after losing a lease.
    """

    __tablename__ = "background_jobs"
    __table_args__ = (
        enum_check_constraint("job_type", BackgroundJobType),
        enum_check_constraint("status", BackgroundJobStatus),
        CheckConstraint("char_length(dedup_key) >= 1", name="dedup_key_non_empty"),
        CheckConstraint("attempt_count >= 0", name="attempt_count_non_negative"),
        CheckConstraint("max_attempts >= 1", name="max_attempts_positive"),
        CheckConstraint("claim_generation >= 0", name="claim_generation_non_negative"),
        CheckConstraint(
            "lease_expires_at IS NULL OR claimed_at IS NULL OR lease_expires_at >= claimed_at",
            name="lease_after_claimed",
        ),
        CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name="completed_after_created",
        ),
        CheckConstraint(
            "dead_lettered_at IS NULL OR dead_lettered_at >= created_at",
            name="dead_lettered_after_created",
        ),
        Index(
            "uq_background_jobs_active_dedup_key",
            "dedup_key",
            unique=True,
            postgresql_where=text("status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')"),
        ),
        Index("ix_background_jobs_status_next_attempt", "status", "next_attempt_at"),
        Index("ix_background_jobs_status_lease_expires", "status", "lease_expires_at"),
    )

    job_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=BackgroundJobStatus.PENDING.value,
        server_default=text(f"'{BackgroundJobStatus.PENDING.value}'"),
    )
    dedup_key: Mapped[str] = mapped_column(String(160), nullable=False)
    execution_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("executions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action_request_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("action_requests.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    recovery_decision_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("recovery_decisions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    scheduled_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        nullable=False,
    )
    claimed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    claim_generation: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    attempt_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )
    max_attempts: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=3,
        server_default=text("3"),
    )
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error_summary: Mapped[str | None] = mapped_column(String(512), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dead_lettered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def __repr__(self) -> str:
        return (
            f"<BackgroundJob id={self.id!s} type={self.job_type!r} status={self.status!r} "
            f"attempts={self.attempt_count}/{self.max_attempts}>"
        )
