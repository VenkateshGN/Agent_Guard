"""Live PostgreSQL 16 integration tests for the AgentGuard Python SDK."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    PolicyEffect,
    PolicyStatus,
)
from app.core.security import generate_api_key
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AgentPermission,
    Approval,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    Policy,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_engine, get_session_factory
from app.main import create_app

_SDK_DIR = str(Path(__file__).resolve().parents[2] / "sdk" / "python")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)

from agentguard import (  # noqa: E402
    AgentGuardAuthError,
    AgentGuardClient,
    AgentGuardIdempotencyConflictError,
)

pytestmark = pytest.mark.integration


def _cleanup(agent_ids: list[UUID], policy_ids: list[UUID]) -> None:
    with get_session_factory()() as session:
        if agent_ids:
            action_ids = list(
                session.execute(
                    select(ActionRequest.id).where(ActionRequest.agent_id.in_(agent_ids))
                )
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
                session.execute(delete(Approval).where(Approval.action_id.in_(action_ids)))
                session.execute(
                    delete(RiskAssessment).where(RiskAssessment.action_id.in_(action_ids))
                )
                session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
            session.execute(delete(AgentPermission).where(AgentPermission.agent_id.in_(agent_ids)))
            session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
            session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        if policy_ids:
            session.execute(delete(Policy).where(Policy.id.in_(policy_ids)))
        session.commit()


@pytest.fixture
def sdk_pg_env() -> Generator[tuple[list[UUID], list[UUID]], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")
    agent_ids: list[UUID] = []
    policy_ids: list[UUID] = []
    try:
        yield agent_ids, policy_ids
    finally:
        _cleanup(agent_ids, policy_ids)


def test_sdk_end_to_end_against_live_postgresql_app(
    sdk_pg_env: tuple[list[UUID], list[UUID]],
) -> None:
    agent_ids, policy_ids = sdk_pg_env
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)

    with get_session_factory()() as session:
        agent = Agent(
            name=f"sdk-e2e-{uuid4().hex[:8]}",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=AgentStatus.ACTIVE.value,
        )
        session.add(agent)
        session.flush()
        agent_ids.append(agent.id)
        session.add(
            AgentAPIKey(
                agent_id=agent.id,
                name="sdk-key",
                key_prefix=gen.key_prefix,
                key_hash=gen.key_hash,
                hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
            )
        )
        policy = Policy(
            name=f"sdk-pol-{uuid4().hex[:8]}",
            version=1,
            action_type="payment.refund",
            effect=PolicyEffect.ALLOW.value,
            priority=10,
            status=PolicyStatus.ACTIVE.value,
            rules={"schema_version": 1},
        )
        session.add(policy)
        session.flush()
        policy_ids.append(policy.id)
        session.add(
            AgentPermission(
                agent_id=agent.id, policy_id=policy.id, is_active=True, granted_by="sdk-test"
            )
        )
        session.commit()

    app = create_app()
    idem_key = f"sdk-idem-{uuid4().hex}"
    with TestClient(app) as tc:
        sdk = AgentGuardClient(base_url="http://testserver", api_key=gen.raw_key, http_client=tc)
        identity = sdk.agents.me()
        assert identity.id == agent.id

        # Submit action + idempotent replay + conflict.
        a1 = sdk.actions.submit(
            action_type="payment.refund",
            name="SDK refund",
            idempotency_key=idem_key,
            requested_payload={"order_id": "ord_sdk", "amount": 20, "currency": "USD"},
            context={"source": "sdk-integration"},
        )
        assert a1.status == ActionState.RECEIVED.value
        assert a1.idempotent_replay is False

        a2 = sdk.actions.submit(
            action_type="payment.refund",
            name="SDK refund",
            idempotency_key=idem_key,
            requested_payload={"order_id": "ord_sdk", "amount": 20, "currency": "USD"},
            context={"source": "sdk-integration"},
        )
        assert a2.id == a1.id
        assert a2.idempotent_replay is True

        with pytest.raises(AgentGuardIdempotencyConflictError):
            sdk.actions.submit(
                action_type="payment.refund",
                name="SDK refund",
                idempotency_key=idem_key,
                requested_payload={"order_id": "ord_sdk", "amount": 99, "currency": "USD"},
            )

        # Read, list, evaluate, approval summary, execute, diagnosis.
        detail = sdk.actions.get(a1.id)
        assert detail.id == a1.id
        listed = sdk.actions.list(limit=10)
        assert any(item.id == a1.id for item in listed.items)

        evaluation = sdk.actions.evaluate(a1.id)
        assert evaluation.status in (
            ActionState.APPROVED.value,
            ActionState.AWAITING_APPROVAL.value,
        )
        _ = sdk.actions.get_approval(a1.id)

        if evaluation.status == ActionState.APPROVED.value:
            execution = sdk.actions.execute(a1.id)
            fetched_exec = sdk.actions.get_execution(a1.id)
            assert fetched_exec.id == execution.id
            attempts = sdk.actions.list_execution_attempts(a1.id)
            assert len(attempts.items) == 1
            diagnosis = sdk.executions.get_diagnosis(execution.id)
            assert diagnosis.execution_id == execution.id

        # Invalid API key raises AgentGuardAuthError without leaking key.
        bad_sdk = AgentGuardClient(
            base_url="http://testserver",
            api_key=f"ag_dev_000000000.{'Z' * 43}",
            http_client=tc,
        )
        with pytest.raises(AgentGuardAuthError) as exc_info:
            bad_sdk.agents.me()
        assert f"ag_dev_000000000.{'Z' * 43}" not in str(exc_info.value)
