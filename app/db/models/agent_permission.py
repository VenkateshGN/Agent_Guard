"""ORM model associating registered AI agents with versioned policies."""

from __future__ import annotations

from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import Boolean, ForeignKey, Index, String, UniqueConstraint, Uuid, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

if TYPE_CHECKING:
    from app.db.models.agent import Agent
    from app.db.models.policy import Policy


class AgentPermission(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Links an Agent to a Policy, enforcing uniqueness per (agent_id, policy_id) pair."""

    __tablename__ = "agent_permissions"
    __table_args__ = (
        UniqueConstraint("agent_id", "policy_id", name="uq_agent_permissions_agent_policy"),
        Index("ix_agent_permissions_agent_id_is_active", "agent_id", "is_active"),
    )

    agent_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # RESTRICT prevents silently deleting a policy that is still assigned to an agent.
    policy_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("policies.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )
    granted_by: Mapped[str | None] = mapped_column(String(120), nullable=True)

    agent: Mapped[Agent] = relationship(back_populates="permissions")
    policy: Mapped[Policy] = relationship(back_populates="agent_permissions")

    def __repr__(self) -> str:
        return (
            f"<AgentPermission id={self.id!s} agent_id={self.agent_id!s} "
            f"policy_id={self.policy_id!s} is_active={self.is_active}>"
        )
