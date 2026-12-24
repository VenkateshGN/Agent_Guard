"""Offline unit tests for Week 5 Step 5B RecoveryDecision ORM and enum updates."""

from __future__ import annotations

from sqlalchemy import CheckConstraint, DateTime, String
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateIndex, CreateTable

from app.core.enums import RecoveryAction
from app.db.models.recovery_decision import RecoveryDecision


def test_recovery_action_enum_includes_no_action_and_preserves_existing() -> None:
    expected = {"RETRY", "RECONCILE", "COMPENSATE", "WAIT", "ESCALATE", "NO_ACTION"}
    assert {member.value for member in RecoveryAction} == expected


def test_recovery_decision_orm_exposes_decided_columns_and_constraints() -> None:
    table = RecoveryDecision.__table__
    assert "decided_by" in table.c
    assert isinstance(table.c["decided_by"].type, String)
    assert table.c["decided_by"].type.length == 120
    assert table.c["decided_by"].nullable is True

    assert "decided_at" in table.c
    assert isinstance(table.c["decided_at"].type, DateTime)
    assert table.c["decided_at"].type.timezone is True
    assert table.c["decided_at"].nullable is True

    check_map = {
        c.name: str(c.sqltext)
        for c in table.constraints
        if isinstance(c, CheckConstraint) and c.name is not None
    }
    assert check_map["ck_recovery_decisions_decided_after_created"] == (
        "decided_at IS NULL OR decided_at >= created_at"
    )
    assert "'NO_ACTION'" in check_map["ck_recovery_decisions_recovery_action_valid"]
    for member in RecoveryAction:
        assert f"'{member.value}'" in check_map["ck_recovery_decisions_recovery_action_valid"]

    table_ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
    assert (
        "CONSTRAINT fk_recovery_decisions_execution_id_executions "
        "FOREIGN KEY(execution_id) REFERENCES executions (id) ON DELETE RESTRICT" in table_ddl
    )
    assert (
        "CONSTRAINT fk_recovery_decisions_execution_attempt_same_exec "
        "FOREIGN KEY(execution_id, execution_attempt_id) "
        "REFERENCES execution_attempts (execution_id, id) ON DELETE RESTRICT" in table_ddl
    )


def test_active_decision_partial_unique_index_definition() -> None:
    table = RecoveryDecision.__table__
    idx = next(
        i for i in table.indexes if i.name == "uq_recovery_decisions_one_active_per_execution"
    )
    assert idx.unique is True
    assert [col.name for col in idx.columns] == ["execution_id"]
    ddl = str(CreateIndex(idx).compile(dialect=postgresql.dialect()))
    assert "UNIQUE INDEX uq_recovery_decisions_one_active_per_execution" in ddl
    assert "WHERE status IN ('PENDING', 'APPROVED')" in ddl
