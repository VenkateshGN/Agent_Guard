"""ORM model for versioned AgentGuard safety and security policies."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sqlalchemy import CheckConstraint, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import PolicyEffect, PolicyStatus
from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, enum_check_constraint

if TYPE_CHECKING:
    from app.db.models.agent_permission import AgentPermission


class Policy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Stores versioned deterministic policy definitions with flexible JSONB rule payloads."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("name", "version", name="uq_policies_name_version"),
        CheckConstraint("version >= 1", name="version_positive"),
        CheckConstraint("priority >= 0", name="priority_non_negative"),
        enum_check_constraint("effect", PolicyEffect),
        enum_check_constraint("status", PolicyStatus),
        Index("ix_policies_status_action_type_priority", "status", "action_type", "priority"),
        Index("ix_policies_rules_gin", "rules", postgresql_using="gin"),
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    # Action pattern such as "payment.refund", "order.cancel", or wildcard "*".
    action_type: Mapped[str] = mapped_column(
        String(120),
        nullable=False,
        default="*",
        server_default=text("'*'"),
    )
    effect: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=PolicyEffect.DENY.value,
        server_default=text(f"'{PolicyEffect.DENY.value}'"),
    )
    # Lower value means higher evaluation precedence.
    priority: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=100,
        server_default=text("100"),
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=PolicyStatus.ACTIVE.value,
        server_default=text(f"'{PolicyStatus.ACTIVE.value}'"),
    )
    # Flexible rule definitions (amount limits, risk thresholds, rate limits, resource scopes).
    rules: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
        server_default=text("'{}'::jsonb"),
    )

    agent_permissions: Mapped[list[AgentPermission]] = relationship(
        back_populates="policy",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return (
            f"<Policy id={self.id!s} name={self.name!r} version={self.version} "
            f"effect={self.effect!r} status={self.status!r}>"
        )
