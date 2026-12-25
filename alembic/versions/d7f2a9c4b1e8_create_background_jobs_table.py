"""create_background_jobs_table

Revision ID: d7f2a9c4b1e8
Revises: c4d9e8f1a2b3
Create Date: 2026-12-25 09:22:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "d7f2a9c4b1e8"
down_revision: str | None = "c4d9e8f1a2b3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "background_jobs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("job_type", sa.String(length=48), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default=sa.text("'PENDING'"),
            nullable=False,
        ),
        sa.Column("dedup_key", sa.String(length=160), nullable=False),
        sa.Column("execution_id", sa.Uuid(), nullable=True),
        sa.Column("action_request_id", sa.Uuid(), nullable=True),
        sa.Column("recovery_decision_id", sa.Uuid(), nullable=True),
        sa.Column("scheduled_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_by", sa.String(length=120), nullable=True),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claim_generation", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_attempts", sa.Integer(), server_default=sa.text("3"), nullable=False),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.Column("last_error_summary", sa.String(length=512), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dead_lettered_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "job_type IN ("
            "'STALE_EXECUTION_SCAN', "
            "'UNKNOWN_EXECUTION_RECONCILIATION', "
            "'APPROVAL_EXPIRATION', "
            "'WAIT_RECOVERY', "
            "'WORKER_MAINTENANCE')",
            name=op.f("ck_background_jobs_job_type_valid"),
        ),
        sa.CheckConstraint(
            "status IN ("
            "'PENDING', 'RUNNING', 'RETRY_WAIT', 'COMPLETED', 'DEAD_LETTERED', 'CANCELLED')",
            name=op.f("ck_background_jobs_status_valid"),
        ),
        sa.CheckConstraint(
            "char_length(dedup_key) >= 1",
            name=op.f("ck_background_jobs_dedup_key_non_empty"),
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name=op.f("ck_background_jobs_attempt_count_non_negative"),
        ),
        sa.CheckConstraint(
            "max_attempts >= 1",
            name=op.f("ck_background_jobs_max_attempts_positive"),
        ),
        sa.CheckConstraint(
            "claim_generation >= 0",
            name=op.f("ck_background_jobs_claim_generation_non_negative"),
        ),
        sa.CheckConstraint(
            "lease_expires_at IS NULL OR claimed_at IS NULL OR lease_expires_at >= claimed_at",
            name=op.f("ck_background_jobs_lease_after_claimed"),
        ),
        sa.CheckConstraint(
            "completed_at IS NULL OR completed_at >= created_at",
            name=op.f("ck_background_jobs_completed_after_created"),
        ),
        sa.CheckConstraint(
            "dead_lettered_at IS NULL OR dead_lettered_at >= created_at",
            name=op.f("ck_background_jobs_dead_lettered_after_created"),
        ),
        sa.ForeignKeyConstraint(
            ["action_request_id"],
            ["action_requests.id"],
            name=op.f("fk_background_jobs_action_request_id_action_requests"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["execution_id"],
            ["executions.id"],
            name=op.f("fk_background_jobs_execution_id_executions"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["recovery_decision_id"],
            ["recovery_decisions.id"],
            name=op.f("fk_background_jobs_recovery_decision_id_recovery_decisions"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_background_jobs")),
    )
    op.create_index(
        "uq_background_jobs_active_dedup_key",
        "background_jobs",
        ["dedup_key"],
        unique=True,
        postgresql_where=sa.text("status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')"),
    )
    op.create_index(
        "ix_background_jobs_status_next_attempt",
        "background_jobs",
        ["status", "next_attempt_at"],
        unique=False,
    )
    op.create_index(
        "ix_background_jobs_status_lease_expires",
        "background_jobs",
        ["status", "lease_expires_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_background_jobs_action_request_id"),
        "background_jobs",
        ["action_request_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_background_jobs_execution_id"),
        "background_jobs",
        ["execution_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_background_jobs_recovery_decision_id"),
        "background_jobs",
        ["recovery_decision_id"],
        unique=False,
    )


def downgrade() -> None:
    bind = op.get_bind()
    active_count = bind.execute(
        sa.text(
            "SELECT COUNT(*) FROM background_jobs "
            "WHERE status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')"
        )
    ).scalar_one()
    if active_count > 0:
        raise RuntimeError(
            f"Cannot downgrade migration d7f2a9c4b1e8: {active_count} active background_jobs "
            "row(s) remain. Drain or cancel them before downgrading."
        )

    op.drop_index(op.f("ix_background_jobs_recovery_decision_id"), table_name="background_jobs")
    op.drop_index(op.f("ix_background_jobs_execution_id"), table_name="background_jobs")
    op.drop_index(op.f("ix_background_jobs_action_request_id"), table_name="background_jobs")
    op.drop_index("ix_background_jobs_status_lease_expires", table_name="background_jobs")
    op.drop_index("ix_background_jobs_status_next_attempt", table_name="background_jobs")
    op.drop_index("uq_background_jobs_active_dedup_key", table_name="background_jobs")
    op.drop_table("background_jobs")
