"""Live PostgreSQL 16 integration tests for Week 5 Step 5D Recovery Policy Evaluator."""

from __future__ import annotations

from collections.abc import Generator
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RiskLevel,
)
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.modules.execution.adapters import (
    AdapterCapabilities,
    AdapterRegistry,
    MockExecutionAdapter,
)
from app.modules.recovery import RecoveryEligibility, RecoveryPolicyEvaluator

pytestmark = pytest.mark.integration


def _valid_snapshot(effect: PolicyEffect = PolicyEffect.ALLOW, *, risk_cap: int = 49) -> dict:
    return {
        "snapshot_version": 1,
        "final_effect": effect.value,
        "reason_code": f"MATCHED_{effect.value}_POLICY",
        "winning_policy_id": str(uuid4()),
        "winning_policy_version": 1,
        "effective_max_risk_score_for_auto_approve": risk_cap,
        "effective_approval_timeout_minutes": None,
        "approval_reason": None,
        "approval_timeout_policy_id": None,
        "evaluated_policy_count": 1,
        "policies": [
            {
                "policy_id": str(uuid4()),
                "name": "Seed Policy",
                "version": 1,
                "priority": 10,
                "action_type": "inventory.update",
                "effect": effect.value,
                "rules_sha256": "deadbeef",
                "matched": True,
                "reason_code": "MATCHED",
                "reason": "matched",
                "details": {},
            }
        ],
    }


def _cleanup(agent_ids: list[UUID]) -> None:
    if not agent_ids:
        return
    with get_session_factory()() as session:
        action_ids = list(
            session.execute(select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids)))
            .scalars()
            .all()
        )
        session.execute(delete(AuditEvent).where(AuditEvent.agent_id.in_(agent_ids)))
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
                session.execute(
                    delete(ExecutionAttempt).where(ExecutionAttempt.execution_id.in_(exec_ids))
                )
                session.execute(delete(Execution).where(Execution.id.in_(exec_ids)))
            session.execute(delete(RiskAssessment).where(RiskAssessment.action_id.in_(action_ids)))
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


def _counts(session: Session) -> dict[str, int]:
    return {
        "actions": int(session.execute(select(func.count(ActionRequest.id))).scalar_one()),
        "risks": int(session.execute(select(func.count(RiskAssessment.id))).scalar_one()),
        "executions": int(session.execute(select(func.count(Execution.id))).scalar_one()),
        "attempts": int(session.execute(select(func.count(ExecutionAttempt.id))).scalar_one()),
        "recovery_decisions": int(
            session.execute(select(func.count(RecoveryDecision.id))).scalar_one()
        ),
        "audits": int(session.execute(select(func.count(AuditEvent.id))).scalar_one()),
    }


def _seed_case(
    session: Session,
    agent_ids: list[UUID],
    *,
    action_type: str = "inventory.update",
    agent_status: AgentStatus = AgentStatus.ACTIVE,
    snapshot: dict | None = None,
    risk_rows: list[tuple[int, RiskLevel, int]] | None = None,
) -> tuple[Agent, Execution]:
    now = utc_now()
    agent = Agent(
        name=f"rpe-{uuid4().hex[:10]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=agent_status.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)

    action = ActionRequest(
        agent_id=agent.id,
        action_type=action_type,
        name="RPE integration case",
        requested_payload={"order_id": "ord_1", "amount": 50},
        context={},
        idempotency_key=f"caller-{uuid4().hex}",
        status=ActionState.FAILED.value,
        policy_snapshot=snapshot if snapshot is not None else _valid_snapshot(),
        correlation_id=f"corr-{uuid4().hex[:12]}",
    )
    session.add(action)
    session.flush()

    for score, level, age_seconds in risk_rows or [(12, RiskLevel.LOW, 10)]:
        session.add(
            RiskAssessment(
                action_id=action.id,
                risk_score=score,
                risk_level=level.value,
                reason=f"seeded {level.value}",
                factors={},
                created_at=now - timedelta(seconds=age_seconds),
            )
        )

    execution = Execution(
        action_id=action.id,
        status=ExecutionState.FAILED.value,
        idempotency_key=f"ag_exec_{uuid4().hex}",
        started_at=now - timedelta(seconds=15),
        completed_at=now - timedelta(seconds=10),
    )
    session.add(execution)
    session.flush()

    session.add(
        ExecutionAttempt(
            execution_id=execution.id,
            attempt_number=1,
            status=ExecutionAttemptStatus.FAILED.value,
            started_at=now - timedelta(seconds=15),
            completed_at=now - timedelta(seconds=10),
            error_type="VALIDATION_ERROR",
        )
    )
    session.add(
        AuditEvent(
            action_id=action.id,
            execution_id=execution.id,
            agent_id=agent.id,
            event_type="execution.failed",
            actor_type=AuditActorType.SYSTEM.value,
            actor_id="seed",
            description="confirmed failed",
            event_data={"error_type": "VALIDATION_ERROR"},
            correlation_id=action.correlation_id,
        )
    )
    session.commit()
    return agent, execution


@pytest.fixture
def pg_env() -> Generator[list[UUID], None, None]:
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
        _cleanup(agent_ids)


def test_recovery_policy_evaluator_reads_persisted_state_read_only(pg_env: list[UUID]) -> None:
    registry = AdapterRegistry(
        adapters=(
            MockExecutionAdapter(
                supported_action_types=frozenset({"inventory.update", "payment.refund"}),
                capabilities=AdapterCapabilities(
                    supports_outcome_lookup=True,
                    supports_authoritative_absence=True,
                    supports_retry_after_absent=True,
                    supports_retry_after_failed=True,
                ),
            ),
        )
    )
    evaluator = RecoveryPolicyEvaluator(adapter_registry=registry)

    with get_session_factory()() as session:
        # 1. Nonfinancial, LOW latest risk (superseding older HIGH risk) -> AUTO_APPROVE_ELIGIBLE.
        agent_ok, exec_ok = _seed_case(
            session,
            pg_env,
            action_type="inventory.update",
            risk_rows=[(70, RiskLevel.HIGH, 60), (15, RiskLevel.LOW, 5)],
        )
        # 2. Financial action with LOW risk + ALLOW -> HUMAN_APPROVAL_REQUIRED.
        agent_fin, exec_fin = _seed_case(
            session,
            pg_env,
            action_type="payment.refund",
            risk_rows=[(5, RiskLevel.LOW, 5)],
        )
        # 3. Inactive agent -> INELIGIBLE.
        agent_inactive, exec_inactive = _seed_case(
            session,
            pg_env,
            agent_status=AgentStatus.SUSPENDED,
        )
        before = _counts(session)

        r_ok_1 = evaluator.evaluate_from_session(
            session,
            execution_id=exec_ok.id,
            recovery_action=RecoveryAction.RETRY,
            agent=agent_ok,
        )
        r_ok_2 = evaluator.evaluate_from_session(
            session,
            execution_id=exec_ok.id,
            recovery_action=RecoveryAction.RETRY,
            agent=agent_ok,
        )
        assert r_ok_1.eligibility is RecoveryEligibility.AUTO_APPROVE_ELIGIBLE
        assert r_ok_1.risk_level is RiskLevel.LOW
        assert r_ok_1.eligibility == r_ok_2.eligibility
        assert r_ok_1.reasons == r_ok_2.reasons

        r_fin = evaluator.evaluate_from_session(
            session,
            execution_id=exec_fin.id,
            recovery_action=RecoveryAction.RETRY,
            agent=agent_fin,
        )
        assert r_fin.eligibility is RecoveryEligibility.HUMAN_APPROVAL_REQUIRED
        assert r_fin.financial_action is True
        assert r_fin.automatic_approval_eligible is False

        r_inact = evaluator.evaluate_from_session(
            session,
            execution_id=exec_inactive.id,
            recovery_action=RecoveryAction.RETRY,
            agent=agent_inactive,
        )
        assert r_inact.eligibility is RecoveryEligibility.INELIGIBLE

        # Zero DB mutations, zero RecoveryDecision rows, zero new AuditEvents.
        after = _counts(session)
        assert after == before
        assert after["recovery_decisions"] == 0
