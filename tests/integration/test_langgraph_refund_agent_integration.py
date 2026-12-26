"""Live PostgreSQL 16 integration tests for Step 8B external LangGraph refund agent.

Uses AgentGuard's real FastAPI endpoints, HMAC authentication, Safety/Policy/Risk engines,
ApprovalService, ExecutionService (with existing MockExecutionAdapter / FaultInjectingAdapter),
FailureDiagnosisService, and RecoveryDecisionService. Stripe end-to-end wiring belongs to Step 8C.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Generator
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    ExecutionState,
    PolicyEffect,
    PolicyStatus,
    RecoveryAction,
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
from app.modules.diagnosis import FailureCategory, FailureCertainty
from app.modules.execution.adapters import AdapterRegistry, MockExecutionAdapter
from app.modules.execution.service import ExecutionService
from app.modules.recovery.service import RecoveryDecisionService
from tests.integration.failure_injection import FaultInjectingAdapter, FaultScriptStep

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
for _path in (str(_ROOT), _SDK_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from agentguard import AgentGuardClient  # noqa: E402

from examples.langgraph_refund_agent import build_refund_agent  # noqa: E402
from integrations.langgraph import ProtectedToolOutcome  # noqa: E402

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_lg8b_test_key_0123456789ABCDEFGH"
_REV_HEADERS = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "refund-demo-reviewer"}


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


def _provision_refund_agent(
    session: Session,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    effect: PolicyEffect,
) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = Agent(
        name=f"lg8b-refund-{uuid4().hex[:8]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)
    session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name="refund-agent-key",
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        )
    )
    policy = Policy(
        name=f"lg8b-refund-policy-{uuid4().hex[:8]}",
        version=1,
        action_type="payment.refund",
        effect=effect.value,
        priority=10,
        status=PolicyStatus.ACTIVE.value,
        rules={"schema_version": 1},
    )
    session.add(policy)
    session.flush()
    policy_ids.append(policy.id)
    session.add(
        AgentPermission(
            agent_id=agent.id,
            policy_id=policy.id,
            is_active=True,
            granted_by="lg8b-test",
        )
    )
    session.commit()
    return agent, gen.raw_key


@pytest.fixture
def refund_db_env() -> Generator[tuple[list[UUID], list[UUID]], None, None]:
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


def _refund_state(idem_key: str) -> dict:
    return {
        "customer_request": "Refund order ORD-8B-100 for $25.00",
        "order_id": "ORD-8B-100",
        "amount": 2500,
        "currency": "USD",
        "payment_intent_id": "pi_demo_8b_123456",
        "reason": "requested_by_customer",
        "context": {"source": "test_langgraph_refund_agent"},
        "idempotency_key": idem_key,
    }


def _configure_mock_router(monkeypatch: pytest.MonkeyPatch, registry: AdapterRegistry) -> None:
    settings = get_settings().model_copy(
        update={
            "reviewer_auth_mode": "legacy_shared_key",
            "reviewer_api_key": SecretStr(_REVIEWER_KEY),
            "rate_limit_enabled": False,
        }
    )
    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.diagnosis.router.get_settings", lambda: settings)
    monkeypatch.setattr("app.modules.recovery.router.get_settings", lambda: settings)
    monkeypatch.setattr(
        "app.modules.execution.router._execution_service",
        ExecutionService(adapter_registry=registry, settings=settings),
    )
    monkeypatch.setattr(
        "app.modules.recovery.router._recovery_service",
        RecoveryDecisionService(adapter_registry=registry, settings=settings),
    )


def test_refund_agent_policy_denial_and_rejection_live_pg(
    refund_db_env: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_ids, policy_ids = refund_db_env
    mock_adapter = MockExecutionAdapter()
    _configure_mock_router(monkeypatch, AdapterRegistry(adapters=(mock_adapter,)))

    with get_session_factory()() as s:
        _, deny_key = _provision_refund_agent(s, agent_ids, policy_ids, effect=PolicyEffect.DENY)
        _, approve_key = _provision_refund_agent(
            s, agent_ids, policy_ids, effect=PolicyEffect.REQUIRE_APPROVAL
        )

    app = create_app()
    with TestClient(app) as tc:
        # 1. Policy denial -> DENIED, zero executions
        with AgentGuardClient(base_url="http://testserver", api_key=deny_key, http_client=tc) as c:
            graph = build_refund_agent(client=c, wait_for_approval=False)
            denied = graph.invoke(_refund_state(f"lg8b-deny-{uuid4().hex[:8]}"))
        assert denied["outcome"] == ProtectedToolOutcome.DENIED.value
        assert denied["policy_decision"] == "DENY"
        assert denied["execution_id"] is None
        assert deny_key not in json.dumps(denied["summary"])

        # 2. Approval-required -> human rejects -> DENIED on resume, zero executions
        idem_rej = f"lg8b-rej-{uuid4().hex[:8]}"
        with AgentGuardClient(
            base_url="http://testserver", api_key=approve_key, http_client=tc
        ) as c:
            graph = build_refund_agent(
                client=c,
                wait_for_approval=False,
                max_poll_attempts=2,
                poll_interval_seconds=0.0,
            )
            pending = graph.invoke(_refund_state(idem_rej))
            assert pending["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value
            assert pending["approval_id"] is not None

            rej_resp = tc.post(
                f"/api/v1/approvals/{pending['approval_id']}/reject",
                headers=_REV_HEADERS,
                json={"reason": "Customer order is outside refund window."},
            )
            assert rej_resp.status_code == 200

            resumed_state = _refund_state(idem_rej)
            resumed_state["action_id"] = pending["action_id"]
            rejected = graph.invoke(resumed_state)

        assert rejected["outcome"] == ProtectedToolOutcome.DENIED.value
        assert rejected["approval_status"] == "REJECTED"
        assert rejected["action_id"] == pending["action_id"]
        assert rejected["idempotency_key"] == idem_rej
        assert rejected["execution_id"] is None
        assert mock_adapter.invocation_count == 0


def test_refund_agent_approve_execute_and_duplicate_idempotency_live_pg(
    refund_db_env: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_ids, policy_ids = refund_db_env
    mock_adapter = MockExecutionAdapter()
    _configure_mock_router(monkeypatch, AdapterRegistry(adapters=(mock_adapter,)))

    with get_session_factory()() as s:
        _, api_key = _provision_refund_agent(
            s, agent_ids, policy_ids, effect=PolicyEffect.REQUIRE_APPROVAL
        )

    app = create_app()
    idem_key = f"lg8b-ok-{uuid4().hex[:8]}"
    with (
        TestClient(app) as tc,
        AgentGuardClient(base_url="http://testserver", api_key=api_key, http_client=tc) as c,
    ):
        graph_no_wait = build_refund_agent(client=c, wait_for_approval=False)
        first = graph_no_wait.invoke(_refund_state(idem_key))
        assert first["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value
        assert first["policy_decision"] == "REQUIRE_APPROVAL"
        assert first["approval_required"] is True
        assert first["execution_id"] is None

        # Approve via isolated reviewer auth.
        approve_resp = tc.post(
            f"/api/v1/approvals/{first['approval_id']}/approve",
            headers=_REV_HEADERS,
            json={"comment": "Verified eligible refund."},
        )
        assert approve_resp.status_code == 200

        # Wait/poll on resume -> sees APPROVED -> executes once through mock adapter.
        graph_poll = build_refund_agent(
            client=c,
            wait_for_approval=True,
            max_poll_attempts=3,
            poll_interval_seconds=0.0,
        )
        resumed_state = _refund_state(idem_key)
        resumed_state["action_id"] = first["action_id"]
        executed = graph_poll.invoke(resumed_state)
        assert executed["outcome"] == ProtectedToolOutcome.EXECUTED.value
        assert executed["action_id"] == first["action_id"]
        assert executed["correlation_id"] == first["correlation_id"]
        assert executed["idempotency_key"] == idem_key
        assert executed["execution_status"] == ExecutionState.SUCCEEDED.value
        assert api_key not in json.dumps(executed["summary"])

        # Duplicate fresh submission with SAME idempotency key replays original identity.
        duplicate = graph_poll.invoke(_refund_state(idem_key))
        assert duplicate["action_id"] == first["action_id"]
        assert duplicate["correlation_id"] == first["correlation_id"]
        assert duplicate["execution_id"] == executed["execution_id"]
        assert duplicate["idempotent_replay"] is True
        assert duplicate["outcome"] == ProtectedToolOutcome.EXECUTED.value
        assert mock_adapter.invocation_count == 1

    with get_session_factory()() as s:
        action = s.get(ActionRequest, UUID(first["action_id"]))
        assert action is not None and action.status == ActionState.COMPLETED.value
        actions_with_key = list(
            s.execute(select(ActionRequest).where(ActionRequest.idempotency_key == idem_key))
            .scalars()
            .all()
        )
        assert len(actions_with_key) == 1


def test_refund_agent_unknown_outcome_no_blind_retry_and_recovery_inspection_live_pg(
    refund_db_env: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    agent_ids, policy_ids = refund_db_env
    fault_adapter = FaultInjectingAdapter(
        supported_action_types=frozenset({"payment.refund"}),
        execute_steps=[
            FaultScriptStep(
                kind="TIMEOUT",
                error_type="TimeoutError",
                error_message="Provider timed out after accepting refund.",
            )
        ],
    )
    _configure_mock_router(monkeypatch, AdapterRegistry(adapters=(fault_adapter,)))

    with get_session_factory()() as s:
        _, api_key = _provision_refund_agent(
            s, agent_ids, policy_ids, effect=PolicyEffect.REQUIRE_APPROVAL
        )

    app = create_app()
    idem_key = f"lg8b-unk-{uuid4().hex[:8]}"
    with (
        TestClient(app) as tc,
        AgentGuardClient(base_url="http://testserver", api_key=api_key, http_client=tc) as c,
    ):
        graph_submit = build_refund_agent(client=c, wait_for_approval=False)
        pending = graph_submit.invoke(_refund_state(idem_key))
        assert pending["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value

        approve_resp = tc.post(
            f"/api/v1/approvals/{pending['approval_id']}/approve",
            headers=_REV_HEADERS,
            json={"comment": "Approve for timeout test."},
        )
        assert approve_resp.status_code == 200

        graph_exec = build_refund_agent(
            client=c,
            wait_for_approval=True,
            max_poll_attempts=2,
            poll_interval_seconds=0.0,
            request_recovery_decision_on_unknown=True,
        )
        resumed_state = _refund_state(idem_key)
        resumed_state["action_id"] = pending["action_id"]
        unknown_res = graph_exec.invoke(resumed_state)

        assert unknown_res["outcome"] == ProtectedToolOutcome.UNKNOWN.value
        assert unknown_res["execution_status"] == ExecutionState.UNKNOWN.value
        assert unknown_res["diagnosis_category"] == FailureCategory.NETWORK_TIMEOUT.value
        assert unknown_res["diagnosis_certainty"] == FailureCertainty.POTENTIALLY_EXECUTED.value
        assert unknown_res["may_have_executed"] is True
        assert unknown_res["recovery_action"] == RecoveryAction.RECONCILE.value
        assert unknown_res["recovery_decision_id"] is not None
        assert fault_adapter.execute_calls == 1

        # Resuming again MUST inspect the existing UNKNOWN execution without retrying!
        resumed_again = graph_exec.invoke(resumed_state)
        assert resumed_again["outcome"] == ProtectedToolOutcome.UNKNOWN.value
        assert resumed_again["execution_id"] == unknown_res["execution_id"]
        assert resumed_again["action_id"] == pending["action_id"]
        assert resumed_again["idempotency_key"] == idem_key
        assert resumed_again["recovery_decision_id"] == unknown_res["recovery_decision_id"]
        assert fault_adapter.execute_calls == 1
        assert api_key not in json.dumps(resumed_again["summary"])
