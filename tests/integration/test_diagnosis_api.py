"""Live PostgreSQL 16 integration tests for Week 5 Step 5C Failure Diagnosis Engine."""

from __future__ import annotations

from collections.abc import Generator
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    AuditActorType,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.security import generate_api_key
from app.db.base import utc_now
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
)
from app.db.session import get_engine, get_session_factory
from app.main import create_app
from app.modules.diagnosis.schemas import FailureCategory, FailureCertainty, FailureSeverity

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_diag_integration_key_0123456789abcdef"
_REVIEWER_ID = "diag-reviewer"


def _create_agent_with_key(session: Session, label: str) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = Agent(
        name=f"diag-{label}-{uuid4().hex[:8]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    api_key = AgentAPIKey(
        agent_id=agent.id,
        name=f"key-{label}",
        key_prefix=gen.key_prefix,
        key_hash=gen.key_hash,
        hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
    )
    session.add(api_key)
    session.flush()
    return agent, gen.raw_key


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
            session.execute(delete(ActionRequest).where(ActionRequest.id.in_(action_ids)))
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


def _table_snapshot(session: Session) -> dict[str, int]:
    return {
        "actions": int(session.execute(select(func.count(ActionRequest.id))).scalar_one()),
        "executions": int(session.execute(select(func.count(Execution.id))).scalar_one()),
        "attempts": int(session.execute(select(func.count(ExecutionAttempt.id))).scalar_one()),
        "audits": int(session.execute(select(func.count(AuditEvent.id))).scalar_one()),
        "recovery_decisions": int(
            session.execute(select(func.count(RecoveryDecision.id))).scalar_one()
        ),
    }


def _seed_execution(
    session: Session,
    *,
    agent: Agent,
    action_status: ActionState,
    exec_status: ExecutionState,
    attempts_spec: list[dict],
    audits_spec: list[dict],
    ext_ref: str | None = None,
) -> Execution:
    now = utc_now()
    action = ActionRequest(
        agent_id=agent.id,
        action_type="payment.refund",
        name="Diagnosis integration test",
        requested_payload={"order_id": "ord_diag_1", "amount": 42, "secret": "NEVER_EXPOSE_BODY"},
        context={"env": "dev"},
        idempotency_key=f"caller-{uuid4().hex}",
        status=action_status.value,
        correlation_id=f"corr-{uuid4().hex[:12]}",
    )
    session.add(action)
    session.flush()
    execution = Execution(
        action_id=action.id,
        status=exec_status.value,
        idempotency_key=f"ag_exec_{uuid4().hex}",
        external_reference=ext_ref,
        started_at=now - timedelta(seconds=30),
        completed_at=(
            now - timedelta(seconds=5)
            if exec_status in (ExecutionState.SUCCEEDED, ExecutionState.FAILED)
            else None
        ),
    )
    session.add(execution)
    session.flush()
    created_attempts: list[ExecutionAttempt] = []
    for spec in attempts_spec:
        att = ExecutionAttempt(execution_id=execution.id, **spec)
        session.add(att)
        created_attempts.append(att)
    session.flush()
    for spec in audits_spec:
        event_data = dict(spec.get("event_data") or {})
        if (
            created_attempts
            and spec["event_type"]
            in (
                "execution.reconciled_succeeded",
                "execution.reconciled_failed",
                "execution.reconciliation_absent",
                "execution.reconciliation_indeterminate",
            )
            and "reconciled_attempt_id" not in event_data
        ):
            event_data["reconciled_attempt_id"] = str(created_attempts[-1].id)
        session.add(
            AuditEvent(
                action_id=action.id,
                execution_id=execution.id,
                agent_id=agent.id,
                actor_type=AuditActorType.SYSTEM.value,
                actor_id="test-seed",
                description=f"seeded {spec['event_type']}",
                correlation_id=action.correlation_id,
                event_type=spec["event_type"],
                event_data=event_data,
            )
        )
    session.commit()
    return execution


@pytest.fixture
def diag_env(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, list[UUID]], None, None]:
    engine = get_engine()
    try:
        with engine.connect():
            pass
    except SQLAlchemyError as exc:
        pytest.skip(f"PostgreSQL unavailable: {exc.__class__.__name__}")

    base = get_settings()
    settings = Settings(
        _env_file=None,
        database_url=base.database_url,
        api_key_pepper=base.api_key_pepper,
        reviewer_api_key=SecretStr(_REVIEWER_KEY),
    )
    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)

    agent_ids: list[UUID] = []
    app = create_app()
    try:
        with TestClient(app) as client:
            yield client, agent_ids
    finally:
        _cleanup(agent_ids)


def test_diagnosis_api_scenarios_and_read_only_invariants(
    diag_env: tuple[TestClient, list[UUID]],
) -> None:
    client, agent_ids = diag_env
    now = utc_now()

    with get_session_factory()() as session:
        agent_a, key_a = _create_agent_with_key(session, "a")
        agent_b, key_b = _create_agent_with_key(session, "b")
        agent_ids.extend([agent_a.id, agent_b.id])

        # 1. Confirmed provider rejection (no side effect).
        exec_rejected = _seed_execution(
            session,
            agent=agent_a,
            action_status=ActionState.FAILED,
            exec_status=ExecutionState.FAILED,
            attempts_spec=[
                {
                    "attempt_number": 1,
                    "status": ExecutionAttemptStatus.FAILED.value,
                    "started_at": now - timedelta(seconds=20),
                    "completed_at": now - timedelta(seconds=19),
                    "error_type": "BUSINESS_REJECTION",
                    "error_message": "RAW_PROVIDER_ERR_TEXT",
                }
            ],
            audits_spec=[
                {"event_type": "execution.started", "event_data": {}},
                {
                    "event_type": "execution.failed",
                    "event_data": {"error_type": "BUSINESS_REJECTION"},
                },
            ],
        )

        # 2. Ambiguous timeout.
        exec_timeout = _seed_execution(
            session,
            agent=agent_a,
            action_status=ActionState.EXECUTING,
            exec_status=ExecutionState.UNKNOWN,
            attempts_spec=[
                {
                    "attempt_number": 1,
                    "status": ExecutionAttemptStatus.TIMEOUT.value,
                    "started_at": now - timedelta(seconds=20),
                    "completed_at": now - timedelta(seconds=5),
                    "error_type": "TimeoutError",
                }
            ],
            audits_spec=[{"event_type": "execution.outcome_unknown", "event_data": {}}],
        )

        # 3. Verification discrepancy after SUCCEEDED.
        exec_discrepancy = _seed_execution(
            session,
            agent=agent_a,
            action_status=ActionState.ESCALATED,
            exec_status=ExecutionState.SUCCEEDED,
            ext_ref="mock_refund_99",
            attempts_spec=[
                {
                    "attempt_number": 1,
                    "status": ExecutionAttemptStatus.SUCCEEDED.value,
                    "started_at": now - timedelta(seconds=25),
                    "completed_at": now - timedelta(seconds=24),
                    "external_reference": "mock_refund_99",
                }
            ],
            audits_spec=[
                {"event_type": "execution.succeeded", "event_data": {}},
                {
                    "event_type": "execution.verification_discrepancy",
                    "event_data": {
                        "claim_token": "SECRET_CLAIM_TOK",
                        "discrepancies": [
                            {"field_name": "amount", "reason_code": "AMOUNT_MISMATCH"}
                        ],
                        "checked_fields": ["amount"],
                    },
                },
            ],
        )

        # 4. Timeout followed by reconciliation FAILED.
        exec_reconciled = _seed_execution(
            session,
            agent=agent_a,
            action_status=ActionState.FAILED,
            exec_status=ExecutionState.FAILED,
            attempts_spec=[
                {
                    "attempt_number": 1,
                    "status": ExecutionAttemptStatus.TIMEOUT.value,
                    "started_at": now - timedelta(seconds=25),
                    "completed_at": now - timedelta(seconds=20),
                    "error_type": "TimeoutError",
                }
            ],
            audits_spec=[
                {"event_type": "execution.outcome_unknown", "event_data": {}},
                {"event_type": "execution.reconciled_failed", "event_data": {}},
            ],
        )

        # 5. Multiple attempts: FAILED #1 then UNKNOWN #2.
        exec_multi = _seed_execution(
            session,
            agent=agent_a,
            action_status=ActionState.EXECUTING,
            exec_status=ExecutionState.UNKNOWN,
            attempts_spec=[
                {
                    "attempt_number": 1,
                    "status": ExecutionAttemptStatus.FAILED.value,
                    "started_at": now - timedelta(seconds=30),
                    "completed_at": now - timedelta(seconds=29),
                    "error_type": "VALIDATION_ERROR",
                },
                {
                    "attempt_number": 2,
                    "status": ExecutionAttemptStatus.UNKNOWN.value,
                    "started_at": now - timedelta(seconds=15),
                    "completed_at": now - timedelta(seconds=14),
                    "error_type": "ConnectionResetError",
                },
            ],
            audits_spec=[{"event_type": "execution.outcome_unknown", "event_data": {}}],
        )

        # 6. Incomplete evidence (no attempts).
        exec_incomplete = _seed_execution(
            session,
            agent=agent_a,
            action_status=ActionState.EXECUTING,
            exec_status=ExecutionState.UNKNOWN,
            attempts_spec=[],
            audits_spec=[],
        )

        before = _table_snapshot(session)

    headers_a = {"Authorization": f"Bearer {key_a}"}
    headers_b = {"Authorization": f"Bearer {key_b}"}
    headers_rev = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID}

    r_rej = client.get(f"/api/v1/executions/{exec_rejected.id}/diagnosis", headers=headers_a)
    assert r_rej.status_code == 200
    b_rej = r_rej.json()
    assert b_rej["category"] == FailureCategory.BUSINESS_REJECTION.value
    assert b_rej["certainty"] == FailureCertainty.CONFIRMED_NO_SIDE_EFFECT.value
    assert b_rej["may_have_executed"] is False
    assert "RAW_PROVIDER_ERR_TEXT" not in r_rej.text
    assert "NEVER_EXPOSE_BODY" not in r_rej.text
    assert exec_rejected.idempotency_key not in r_rej.text

    r_to = client.get(f"/api/v1/executions/{exec_timeout.id}/diagnosis", headers=headers_a)
    assert r_to.status_code == 200
    assert r_to.json()["category"] == FailureCategory.NETWORK_TIMEOUT.value
    assert r_to.json()["certainty"] == FailureCertainty.POTENTIALLY_EXECUTED.value
    assert r_to.json()["may_have_executed"] is True

    r_disc = client.get(f"/api/v1/executions/{exec_discrepancy.id}/diagnosis", headers=headers_rev)
    assert r_disc.status_code == 200
    assert r_disc.json()["category"] == FailureCategory.VERIFICATION_DISCREPANCY.value
    assert r_disc.json()["severity"] == FailureSeverity.CRITICAL.value
    assert r_disc.json()["certainty"] == FailureCertainty.CONFIRMED_EXECUTED_INCONSISTENT.value
    assert "SECRET_CLAIM_TOK" not in r_disc.text

    r_rec = client.get(f"/api/v1/executions/{exec_reconciled.id}/diagnosis", headers=headers_a)
    assert r_rec.status_code == 200
    assert r_rec.json()["category"] == FailureCategory.NETWORK_TIMEOUT.value
    assert r_rec.json()["certainty"] == FailureCertainty.INSUFFICIENT_EVIDENCE.value
    assert any(item["code"] == "RECONCILIATION_EVENT" for item in r_rec.json()["evidence"])

    r_multi = client.get(f"/api/v1/executions/{exec_multi.id}/diagnosis", headers=headers_a)
    assert r_multi.status_code == 200
    assert r_multi.json()["latest_attempt_number"] == 2
    assert r_multi.json()["category"] == FailureCategory.CONNECTION_FAILURE.value
    assert r_multi.json()["certainty"] == FailureCertainty.POTENTIALLY_EXECUTED.value

    r_inc = client.get(f"/api/v1/executions/{exec_incomplete.id}/diagnosis", headers=headers_a)
    assert r_inc.status_code == 200
    assert r_inc.json()["category"] == FailureCategory.UNKNOWN_FAILURE.value
    assert r_inc.json()["certainty"] == FailureCertainty.INSUFFICIENT_EVIDENCE.value

    # Cross-agent access MUST return 404.
    r_cross = client.get(f"/api/v1/executions/{exec_rejected.id}/diagnosis", headers=headers_b)
    assert r_cross.status_code == 404
    assert r_cross.json()["error"]["code"] == "EXECUTION_NOT_FOUND"

    # Verify DB rows and audit event counts are completely unchanged (read-only).
    with get_session_factory()() as session:
        after = _table_snapshot(session)
        assert after == before
