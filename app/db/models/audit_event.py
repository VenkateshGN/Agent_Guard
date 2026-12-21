"""ORM model for append-only audit trail events across AgentGuard."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import ForeignKey, Index, String, Text, Uuid, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AuditActorType
from app.db.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.action_request import ActionRequest
    from app.db.models.agent import Agent
    from app.db.models.execution import Execution


class AuditEvent(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Append-only audit record capturing AgentGuard decisions and lifecycle transitions.

    Application repositories MUST expose only insert/read operations for AuditEvent
    (no update or delete). Intentionally omits `updated_at`.
    """

    __tablename__ = "audit_events"
    __table_args__ = (
        enum_check_constraint("actor_type", AuditActorType),
        Index("ix_audit_events_created_at", "created_at"),
        Index("ix_audit_events_event_type_created_at", "event_type", "created_at"),
    )

    # SET NULL keeps audit rows intact even if referenced entities were ever purged later.
    action_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("action_requests.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    execution_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("executions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    agent_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agents.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    # Never store API keys, tokens, passwords, or raw credentials in event_data.
    event_data: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)

    action: Mapped[ActionRequest | None] = relationship(back_populates="audit_events")
    execution: Mapped[Execution | None] = relationship(back_populates="audit_events")
    agent: Mapped[Agent | None] = relationship()

    def __repr__(self) -> str:
        return (
            f"<AuditEvent id={self.id!s} event_type={self.event_type!r} "
            f"actor_type={self.actor_type!r} correlation_id={self.correlation_id!r}>"
        )
