"""ORM model for AI agent action requests submitted to AgentGuard."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import ActionState
from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.agent import Agent
    from app.db.models.approval import Approval
    from app.db.models.audit_event import AuditEvent
    from app.db.models.execution import Execution
    from app.db.models.risk_assessment import RiskAssessment


class ActionRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Records every action submitted by an AI agent and its governance lifecycle state."""

    __tablename__ = "action_requests"
    __table_args__ = (
        UniqueConstraint(
            "agent_id",
            "idempotency_key",
            name="uq_action_requests_agent_idempotency",
        ),
        enum_check_constraint("status", ActionState),
        CheckConstraint("char_length(idempotency_key) >= 1", name="idempotency_key_non_empty"),
        Index("ix_action_requests_agent_status_created", "agent_id", "status", "created_at"),
        Index("ix_action_requests_created_at", "created_at"),
    )

    # RESTRICT preserves historical actions and audit trails; suspend/revoke agents instead.
    agent_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agents.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    action_type: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Never store plaintext credentials or secrets in requested_payload or context.
    requested_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    context: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    idempotency_key: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ActionState.RECEIVED.value,
        server_default=text(f"'{ActionState.RECEIVED.value}'"),
        index=True,
    )
    # Immutable snapshot of policies evaluated at decision time for historical explainability.
    policy_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)

    agent: Mapped[Agent] = relationship()
    risk_assessments: Mapped[list[RiskAssessment]] = relationship(
        back_populates="action",
        passive_deletes=True,
    )
    approvals: Mapped[list[Approval]] = relationship(
        back_populates="action",
        passive_deletes=True,
    )
    execution: Mapped[Execution | None] = relationship(
        back_populates="action",
        uselist=False,
        passive_deletes=True,
    )
    audit_events: Mapped[list[AuditEvent]] = relationship(
        back_populates="action",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return (
            f"<ActionRequest id={self.id!s} agent_id={self.agent_id!s} "
            f"action_type={self.action_type!r} status={self.status!r}>"
        )
