"""ORM model for registered AI agents monitored by AgentGuard."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sqlalchemy import Index, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AgentEnvironment, AgentStatus
from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.agent_api_key import AgentAPIKey
    from app.db.models.agent_permission import AgentPermission


class Agent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Represents an external AI agent registered with AgentGuard."""

    __tablename__ = "agents"
    __table_args__ = (
        UniqueConstraint("name"),
        enum_check_constraint("environment", AgentEnvironment),
        enum_check_constraint("status", AgentStatus),
        Index("ix_agents_status_environment", "status", "environment"),
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    environment: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=AgentEnvironment.DEVELOPMENT.value,
        server_default=text(f"'{AgentEnvironment.DEVELOPMENT.value}'"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=AgentStatus.ACTIVE.value,
        server_default=text(f"'{AgentStatus.ACTIVE.value}'"),
    )
    # Python attr uses trailing underscore because `metadata` is reserved by DeclarativeBase.
    metadata_: Mapped[dict[str, Any]] = mapped_column(
        "metadata",
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )

    api_keys: Mapped[list[AgentAPIKey]] = relationship(
        back_populates="agent",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    permissions: Mapped[list[AgentPermission]] = relationship(
        back_populates="agent",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return (
            f"<Agent id={self.id!s} name={self.name!r} "
            f"environment={self.environment!r} status={self.status!r}>"
        )
