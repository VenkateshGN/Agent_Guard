"""Live PostgreSQL 16 integration tests for Week 5 Step 5B migration 0004 & constraints."""

from __future__ import annotations

from collections.abc import Generator
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.db.base import utc_now
from app.db.models import ActionRequest, Agent, Execution, RecoveryDecision
from app.db.session import get_engine, get_session_factory

pytestmark = pytest.mark.integration

_PREV_REV = "ff0546ee56fe"
_HEAD_REV = "c4d9e8f1a2b3"


def _alembic_cfg() -> Config:
    cfg = Config("alembic.ini")
    # Force-parse alembic.ini, then clear config_file_name so env.py does not call
    # fileConfig(..., disable_existing_loggers=True) and break pytest caplog in later tests.
    _ = cfg.file_config
    cfg.config_file_name = None
    return cfg


def _cleanup_agents(agent_ids: list[UUID]) -> None:
    if not agent_ids:
        return
    with get_session_factory()() as session:
        action_ids = list(
            session.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
            .scalars()
            .all()
        )
        if action_ids:
            exec_ids = list(
                session.execute(select(Execution.id).where(Execution.action_id.in_(action_ids)))
                .scalars()
                .all()
            )
            if exec_ids:
                session.execute(
                    delete(RecoveryDecision).where(RecoveryDecision.execution_id.in_(exec_ids))
                )
                session.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


def _create_execution(session: Session, agent_ids: list[UUID]) -> Execution:
    agent = Agent(
        name=f"mig0004-{uuid4().hex[:10]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)
    action = ActionRequest(
        agent_id=agent.id,
        action_type="payment.refund",
        name="Migration test refund",
        idempotency_key=f"idem-{uuid4().hex}",
        status=ActionState.FAILED.value,
        correlation_id=f"corr-{uuid4().hex[:12]}",
    )
    session.add(action)
    session.flush()
    execution = Execution(
        action_id=action.id,
        status=ExecutionState.FAILED.value,
        idempotency_key=f"ag_exec_{uuid4().hex}",
    )
    session.add(execution)
    session.flush()
    return execution


@pytest.fixture
def mig_env() -> Generator[list[UUID], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")

    agent_ids: list[UUID] = []
    try:
        yield agent_ids
    finally:
        _cleanup_agents(agent_ids)
        command.upgrade(_alembic_cfg(), _HEAD_REV)


def test_migration_0004_constraints_and_active_uniqueness(mig_env: list[UUID]) -> None:
    """Verify NO_ACTION, nullable decided_*, temporal CHECK, and active partial unique index."""
    with get_session_factory()() as session:
        execution = _create_execution(session, mig_env)
        now = utc_now()

        # NO_ACTION with NULL decided_by / decided_at accepted.
        no_act = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.NO_ACTION.value,
            reason="Already resolved cleanly.",
            status=RecoveryDecisionStatus.EXECUTED.value,
            decided_by=None,
            decided_at=None,
        )
        session.add(no_act)
        session.flush()
        assert no_act.decided_by is None
        assert no_act.decided_at is None

        # decided_at before created_at rejected.
        bad_ts = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.WAIT.value,
            reason="Invalid timestamp.",
            status=RecoveryDecisionStatus.EXECUTED.value,
            created_at=now,
            decided_at=now - timedelta(seconds=1),
        )
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(bad_ts)
            session.flush()

        # One PENDING decision accepted.
        d1 = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.RETRY.value,
            reason="First pending retry.",
            status=RecoveryDecisionStatus.PENDING.value,
        )
        session.add(d1)
        session.flush()

        # Second PENDING decision for same execution rejected.
        d2 = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.ESCALATE.value,
            reason="Duplicate pending.",
            status=RecoveryDecisionStatus.PENDING.value,
        )
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(d2)
            session.flush()

        # APPROVED decision alongside existing PENDING rejected.
        d3 = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.RECONCILE.value,
            reason="Duplicate approved.",
            status=RecoveryDecisionStatus.APPROVED.value,
        )
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(d3)
            session.flush()

        # Transition PENDING -> DENIED releases unique slot.
        d1.status = RecoveryDecisionStatus.DENIED.value
        d1.decided_by = "reviewer-alice"
        d1.decided_at = utc_now()
        session.flush()

        # Subsequent APPROVED decision accepted after DENIED.
        decided_at_d4 = utc_now()
        d4 = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.RETRY.value,
            reason="New approved retry.",
            status=RecoveryDecisionStatus.APPROVED.value,
            decided_by="reviewer-bob",
            created_at=decided_at_d4,
            decided_at=decided_at_d4,
        )
        session.add(d4)
        session.flush()

        # Transition APPROVED -> EXECUTED releases unique slot for another decision.
        d4.status = RecoveryDecisionStatus.EXECUTED.value
        session.flush()

        d5 = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.WAIT.value,
            reason="Subsequent decision after executed.",
            status=RecoveryDecisionStatus.PENDING.value,
        )
        session.add(d5)
        session.flush()
        session.commit()


def test_migration_0004_downgrade_refuses_no_action_and_reupgrades(mig_env: list[UUID]) -> None:
    """Downgrade refuses when NO_ACTION exists, succeeds once cleared, and re-upgrades cleanly."""
    cfg = _alembic_cfg()

    # Insert a NO_ACTION row and verify downgrade aborts loudly without losing data.
    with get_session_factory()() as session:
        execution = _create_execution(session, mig_env)
        no_act = RecoveryDecision(
            execution_id=execution.id,
            recovery_action=RecoveryAction.NO_ACTION.value,
            reason="Guard downgrade test.",
            status=RecoveryDecisionStatus.EXECUTED.value,
        )
        session.add(no_act)
        session.commit()
        no_act_id = no_act.id

    with pytest.raises(RuntimeError, match="NO_ACTION"):
        command.downgrade(cfg, _PREV_REV)

    with get_session_factory()() as session:
        assert session.get(RecoveryDecision, no_act_id) is not None
        session.execute(delete(RecoveryDecision).where(RecoveryDecision.id == no_act_id))
        session.commit()

    # With no NO_ACTION rows, downgrade and re-upgrade must both succeed cleanly.
    # Also ensure an existing pre-0004 row survives upgrade cleanly.
    with get_session_factory()() as session:
        # Leave execution row intact across downgrade/upgrade.
        existing_exec = session.execute(select(Execution).limit(1)).scalar_one()
        existing_exec_id = existing_exec.id

    command.downgrade(cfg, _PREV_REV)
    with get_session_factory()() as session:
        # Insert a valid pre-0004 decision row before re-upgrading.
        pre_row = RecoveryDecision(
            execution_id=existing_exec_id,
            recovery_action=RecoveryAction.RECONCILE.value,
            reason="Pre-0004 historical row.",
            status=RecoveryDecisionStatus.EXECUTED.value,
        )
        # Cannot use ORM INSERT with new columns while downgraded; use raw SQL.
        from sqlalchemy import text

        session.execute(
            text(
                "INSERT INTO recovery_decisions "
                "(id, execution_id, recovery_action, reason, details, status) "
                "VALUES (:id, :eid, :act, :reason, '{}'::jsonb, :status)"
            ),
            {
                "id": uuid4(),
                "eid": existing_exec_id,
                "act": pre_row.recovery_action,
                "reason": pre_row.reason,
                "status": pre_row.status,
            },
        )
        session.commit()

    command.upgrade(cfg, _HEAD_REV)
    with get_session_factory()() as session:
        rows = list(
            session.execute(
                select(RecoveryDecision).where(RecoveryDecision.execution_id == existing_exec_id)
            )
            .scalars()
            .all()
        )
        assert len(rows) == 1
        assert rows[0].decided_by is None
        assert rows[0].decided_at is None
