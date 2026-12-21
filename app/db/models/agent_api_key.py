"""ORM model for hashed API credentials issued to registered AI agents."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING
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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import APIKeyHashAlgorithm
from app.db.base import Base, CreatedAtMixin, UUIDPrimaryKeyMixin, enum_check_constraint, utc_now

if TYPE_CHECKING:
    from app.db.models.agent import Agent


class AgentAPIKey(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    """Stores cryptographic hashes of agent API keys; plaintext keys are never persisted."""

    __tablename__ = "agent_api_keys"
    __table_args__ = (
        UniqueConstraint("key_hash"),
        enum_check_constraint("hash_algorithm", APIKeyHashAlgorithm),
        CheckConstraint("char_length(key_prefix) >= 6", name="key_prefix_min_length"),
        # SHA-256 / HMAC-SHA256 hex digests are 64 chars; guards against short plaintext values.
        CheckConstraint("char_length(key_hash) >= 64", name="key_hash_min_length"),
        CheckConstraint(
            "expires_at IS NULL OR expires_at > created_at",
            name="expires_after_created",
        ),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="revoked_after_created",
        ),
        Index("ix_agent_api_keys_agent_id_revoked_at", "agent_id", "revoked_at"),
    )

    agent_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # Non-secret identifier prefix (e.g., "ag_live_9f3a") for safe lookup and logging.
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    # Cryptographic digest only (e.g., HMAC-SHA256 / HMAC-SHA512 hex); never plaintext.
    key_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    hash_algorithm: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=APIKeyHashAlgorithm.HMAC_SHA256.value,
        server_default=text(f"'{APIKeyHashAlgorithm.HMAC_SHA256.value}'"),
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    agent: Mapped[Agent] = relationship(back_populates="api_keys")

    @property
    def is_revoked(self) -> bool:
        """Return True when this API key has been explicitly revoked."""
        return self.revoked_at is not None

    def is_expired(self, at: datetime | None = None) -> bool:
        """Return True when an expiration timestamp is set and has passed."""
        if self.expires_at is None:
            return False
        reference = at or utc_now()
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=UTC)
        return reference >= expires

    def is_active(self, at: datetime | None = None) -> bool:
        """Return True only when the key is neither revoked nor expired."""
        return not self.is_revoked and not self.is_expired(at=at)

    def __repr__(self) -> str:
        return (
            f"<AgentAPIKey id={self.id!s} agent_id={self.agent_id!s} "
            f"key_prefix={self.key_prefix!r} revoked={self.is_revoked}>"
        )
