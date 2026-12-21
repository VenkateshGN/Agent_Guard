"""SQLAlchemy 2.0 DeclarativeBase, naming conventions, and reusable column mixins."""

from datetime import UTC, datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, MetaData, Uuid, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Deterministic constraint and index names ensure Alembic autogenerate and downgrades stay reliable.
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def enum_check_constraint(
    column_name: str,
    enum_cls: type[StrEnum],
    constraint_name: str | None = None,
) -> CheckConstraint:
    """Build a PostgreSQL-friendly CHECK constraint for a string-backed StrEnum column.

    Using VARCHAR + CHECK constraints keeps state values strictly validated at the database
    layer while avoiding rigid native ENUM alterations during future schema migrations.
    """
    allowed_values = ", ".join(f"'{member.value}'" for member in enum_cls)
    return CheckConstraint(
        f"{column_name} IN ({allowed_values})",
        name=constraint_name or f"{column_name}_valid",
    )


class Base(DeclarativeBase):
    """Shared declarative base class for all AgentGuard ORM models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class UUIDPrimaryKeyMixin:
    """Provides a UUID v4 primary key column mapped with SQLAlchemy 2.0 typing."""

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )


class CreatedAtMixin:
    """Provides an immutable timezone-aware UTC creation timestamp."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        server_default=func.now(),
        nullable=False,
    )


class TimestampMixin(CreatedAtMixin):
    """Provides timezone-aware UTC created_at and updated_at columns."""

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now,
        server_default=func.now(),
        nullable=False,
    )
