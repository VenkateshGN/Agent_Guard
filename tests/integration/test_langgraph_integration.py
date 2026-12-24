"""Unit & live PostgreSQL 16 integration tests for Week 6 Step 6B LangGraph integration."""

from __future__ import annotations

import sys
from collections.abc import Generator
from pathlib import Path
from uuid import UUID, uuid4

import httpx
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
from app.modules.execution.adapters import ReconciliationOutcome
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.service import ExecutionService

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
if _SDK_DIR not in sys.path:
    sys.path.insert(0, _SDK_DIR)

from agentguard import AgentGuardClient  # noqa: E402

from integrations.langgraph import (  # noqa: E402
    ProtectedExecutionBypassError,
    ProtectedTool,
    ProtectedToolOutcome,
    assert_no_secrets_in_state,
    build_agentguard_graph,
)
from integrations.langgraph.examples.order_management_demo import (  # noqa: E402
    MockOrderManagementAdapter,
    build_demo_registry,
)

pytestmark = pytest.mark.integration

_REVIEWER_KEY = "rev_langgraph_6b_key_0123456789ABCDEFGH"
_REV_HEADERS = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": "lg-reviewer"}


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


def _provision(
    session: Session,
    agent_ids: list[UUID],
    policy_ids: list[UUID],
    *,
    action_type: str,
    effect: PolicyEffect,
) -> tuple[Agent, str]:
    pepper = get_settings().api_key_pepper.get_secret_value()
    gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
    agent = Agent(
        name=f"lg6b-{uuid4().hex[:8]}",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    session.add(agent)
    session.flush()
    agent_ids.append(agent.id)
    session.add(
        AgentAPIKey(
            agent_id=agent.id,
            name="lg-key",
            key_prefix=gen.key_prefix,
            key_hash=gen.key_hash,
            hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
        )
    )
    policy = Policy(
        name=f"lg-pol-{uuid4().hex[:8]}",
        version=1,
        action_type=action_type,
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
            agent_id=agent.id, policy_id=policy.id, is_active=True, granted_by="lg-test"
        )
    )
    session.commit()
    return agent, gen.raw_key


@pytest.fixture
def lg_env() -> Generator[tuple[list[UUID], list[UUID]], None, None]:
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


def test_secrets_forbidden_in_langgraph_state_and_protected_tool_has_no_local_handler() -> None:
    with pytest.raises(ProtectedExecutionBypassError):
        assert_no_secrets_in_state({"task_input": "x", "api_key": "secret"})
    with pytest.raises(ProtectedExecutionBypassError):
        assert_no_secrets_in_state({"reviewer_key": "secret"})

    import inspect

    sig = inspect.signature(ProtectedTool.__init__)
    assert "handler" not in sig.parameters
    assert "callable" not in sig.parameters


def test_langgraph_transport_timeout_and_invalid_credentials() -> None:
    api_key = f"ag_dev_123456789.{'Q' * 43}"

    def _timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=api_key,
        transport=httpx.MockTransport(_timeout),
    ) as client:
        graph = build_agentguard_graph(client=client)
        res = graph.invoke(
            {
                "task_input": "check inventory",
                "action_type": "inventory.check",
                "tool_name": "Inventory Check",
                "requested_payload": {"sku": "SKU-1"},
                "idempotency_key": "lg-to-1",
            }
        )
        assert res["outcome"] == ProtectedToolOutcome.UNKNOWN.value
        assert api_key not in str(res)
    assert client.is_closed is True


def test_langgraph_scenarios_a_b_c_d_and_unregistered_adapter_live_pg(
    lg_env: tuple[list[UUID], list[UUID]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise Scenarios A–D + idempotency replay + unregistered adapter against live PG16."""
    agent_ids, policy_ids = lg_env
    adapter = MockOrderManagementAdapter(lost_response_keys={"order.create"})
    registry = build_demo_registry(adapter)
    settings = get_settings().model_copy(update={"reviewer_api_key": SecretStr(_REVIEWER_KEY)})

    monkeypatch.setattr("app.modules.approvals.dependencies.get_settings", lambda: settings)
    monkeypatch.setattr(
        "app.modules.execution.router._execution_service",
        ExecutionService(adapter_registry=registry, settings=settings),
    )
    monkeypatch.setattr(
        "app.modules.execution.router._reconciliation_service",
        ReconciliationService(adapter_registry=registry, settings=settings),
    )

    with get_session_factory()() as s:
        _, key_allow = _provision(
            s, agent_ids, policy_ids, action_type="inventory.check", effect=PolicyEffect.ALLOW
        )
        _, key_approve = _provision(
            s,
            agent_ids,
            policy_ids,
            action_type="payment.refund",
            effect=PolicyEffect.REQUIRE_APPROVAL,
        )
        _, key_deny = _provision(
            s, agent_ids, policy_ids, action_type="order.cancel", effect=PolicyEffect.DENY
        )
        _, key_ambig = _provision(
            s, agent_ids, policy_ids, action_type="order.create", effect=PolicyEffect.ALLOW
        )
        _, key_unreg = _provision(
            s, agent_ids, policy_ids, action_type="crm.update", effect=PolicyEffect.ALLOW
        )

    app = create_app()
    with TestClient(app) as tc:
        # Scenario A: Safe inventory.check executes strictly through AgentGuard.
        sdk_a = AgentGuardClient(base_url="http://testserver", api_key=key_allow, http_client=tc)
        graph_a = build_agentguard_graph(client=sdk_a)
        idem_a = f"lg-a-{uuid4().hex}"
        out_a = graph_a.invoke(
            {
                "task_input": "Check stock",
                "action_type": "inventory.check",
                "tool_name": "Inventory Check",
                "requested_payload": {"sku": "SKU-42"},
                "idempotency_key": idem_a,
            }
        )
        assert out_a["outcome"] == ProtectedToolOutcome.EXECUTED.value
        assert out_a["execution_status"] == ExecutionState.SUCCEEDED.value
        assert adapter.side_effect_count == 1

        # Idempotent replay on same key does NOT create a second side effect.
        replay_a = graph_a.invoke(
            {
                "task_input": "Check stock again",
                "action_type": "inventory.check",
                "tool_name": "Inventory Check",
                "requested_payload": {"sku": "SKU-42"},
                "idempotency_key": idem_a,
            }
        )
        assert replay_a["idempotent_replay"] is True
        assert replay_a["action_id"] == out_a["action_id"]
        assert adapter.side_effect_count == 1

        # Scenario B: payment.refund requires human approval; business adapter NOT invoked.
        sdk_b = AgentGuardClient(base_url="http://testserver", api_key=key_approve, http_client=tc)
        graph_b = build_agentguard_graph(client=sdk_b)
        out_b = graph_b.invoke(
            {
                "task_input": "Refund order",
                "action_type": "payment.refund",
                "tool_name": "Payment Refund",
                "requested_payload": {"order_id": "ord-lg-1", "amount": 50, "currency": "USD"},
                "idempotency_key": f"lg-b-{uuid4().hex}",
            }
        )
        assert out_b["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value
        assert out_b["approval_required"] is True
        assert out_b["approval_status"] == "PENDING"
        assert out_b["execution_id"] is None
        assert adapter.side_effect_count == 1

        # Scenario C: order.cancel explicitly DENIED; business adapter NOT invoked.
        sdk_c = AgentGuardClient(base_url="http://testserver", api_key=key_deny, http_client=tc)
        graph_c = build_agentguard_graph(client=sdk_c)
        out_c = graph_c.invoke(
            {
                "task_input": "Cancel order",
                "action_type": "order.cancel",
                "tool_name": "Order Cancel",
                "requested_payload": {"order_id": "ord-lg-2"},
                "idempotency_key": f"lg-c-{uuid4().hex}",
            }
        )
        assert out_c["outcome"] == ProtectedToolOutcome.DENIED.value
        assert out_c["execution_id"] is None
        assert adapter.side_effect_count == 1

        # Scenario D: order.create accepted by provider, response lost -> UNKNOWN, NO retry,
        # diagnosis + reconciliation confirms SUCCEEDED with 1 side effect.
        sdk_d = AgentGuardClient(base_url="http://testserver", api_key=key_ambig, http_client=tc)
        graph_d = build_agentguard_graph(client=sdk_d)
        out_d = graph_d.invoke(
            {
                "task_input": "Create order",
                "action_type": "order.create",
                "tool_name": "Order Create",
                "requested_payload": {"sku": "SKU-99", "qty": 1},
                "idempotency_key": f"lg-d-{uuid4().hex}",
            }
        )
        assert out_d["outcome"] == ProtectedToolOutcome.UNKNOWN.value
        assert out_d["execution_status"] == ExecutionState.UNKNOWN.value
        assert adapter.side_effect_count == 2  # inventory.check (1) + order.create (1)

        diag = sdk_d.executions.get_diagnosis(out_d["execution_id"])
        assert diag.category == FailureCategory.NETWORK_TIMEOUT.value
        assert diag.certainty == FailureCertainty.POTENTIALLY_EXECUTED.value

        r_rec = tc.post(
            f"/api/v1/executions/{out_d['execution_id']}/reconcile",
            headers=_REV_HEADERS,
        )
        assert r_rec.status_code == 200
        assert r_rec.json()["outcome"] == ReconciliationOutcome.SUCCEEDED.value
        assert adapter.side_effect_count == 2

        # Unregistered action_type fails closed (422 UNSUPPORTED_ACTION_TYPE) — no bypass.
        sdk_u = AgentGuardClient(base_url="http://testserver", api_key=key_unreg, http_client=tc)
        tool_u = ProtectedTool(client=sdk_u, action_type="crm.update", tool_name="CRM Update")
        out_u = tool_u.invoke(
            requested_payload={"customer_id": "c1"},
            idempotency_key=f"lg-u-{uuid4().hex}",
        )
        assert out_u.outcome is ProtectedToolOutcome.BLOCKED
        assert out_u.error_code == "UNSUPPORTED_ACTION_TYPE"
        assert adapter.side_effect_count == 2

        with get_session_factory()() as s:
            assert (
                s.get(ActionRequest, UUID(out_b["action_id"])).status
                == ActionState.AWAITING_APPROVAL.value
            )
            assert (
                s.get(ActionRequest, UUID(out_c["action_id"])).status == ActionState.REJECTED.value
            )
