"""extend_recovery_decisions_for_week5

Revision ID: c4d9e8f1a2b3
Revises: ff0546ee56fe
Create Date: 2026-12-24 18:10:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "c4d9e8f1a2b3"
down_revision: str | None = "ff0546ee56fe"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("ck_recovery_decisions_recovery_action_valid"),
        "recovery_decisions",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_recovery_decisions_recovery_action_valid"),
        "recovery_decisions",
        "recovery_action IN ('RETRY', 'RECONCILE', 'COMPENSATE', 'WAIT', 'ESCALATE', 'NO_ACTION')",
    )
    op.add_column(
        "recovery_decisions",
        sa.Column("decided_by", sa.String(length=120), nullable=True),
    )
    op.add_column(
        "recovery_decisions",
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_recovery_decisions_decided_after_created"),
        "recovery_decisions",
        "decided_at IS NULL OR decided_at >= created_at",
    )
    op.create_index(
        "uq_recovery_decisions_one_active_per_execution",
        "recovery_decisions",
        ["execution_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('PENDING', 'APPROVED')"),
    )


def downgrade() -> None:
    bind = op.get_bind()
    no_action_count = bind.execute(
        sa.text("SELECT COUNT(*) FROM recovery_decisions WHERE recovery_action = 'NO_ACTION'")
    ).scalar_one()
    if no_action_count > 0:
        raise RuntimeError(
            f"Cannot downgrade migration c4d9e8f1a2b3: {no_action_count} recovery_decisions "
            "row(s) use recovery_action = 'NO_ACTION'. Remove or archive them before downgrading."
        )

    op.drop_index(
        "uq_recovery_decisions_one_active_per_execution",
        table_name="recovery_decisions",
    )
    op.drop_constraint(
        op.f("ck_recovery_decisions_decided_after_created"),
        "recovery_decisions",
        type_="check",
    )
    op.drop_column("recovery_decisions", "decided_at")
    op.drop_column("recovery_decisions", "decided_by")
    op.drop_constraint(
        op.f("ck_recovery_decisions_recovery_action_valid"),
        "recovery_decisions",
        type_="check",
    )
    op.create_check_constraint(
        op.f("ck_recovery_decisions_recovery_action_valid"),
        "recovery_decisions",
        "recovery_action IN ('RETRY', 'RECONCILE', 'COMPENSATE', 'WAIT', 'ESCALATE')",
    )
