"""Live PostgreSQL 16 integration tests for StripeRefundTestAdapter via subprocess isolation.

Runs a real local fake Stripe HTTP server (stdlib http.server) so the real Step 7C worker
subprocess performs genuine HTTP requests over localhost without needing real Stripe keys.
"""

from __future__ import annotations

import http.server
import json
import threading
import time
from collections.abc import Generator
from urllib.parse import parse_qs
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import delete, select

from app.core.config import Settings, get_settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    APIKeyHashAlgorithm,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.security import generate_api_key
from app.db.models import (
    ActionRequest,
    Agent,
    AgentAPIKey,
    AuditEvent,
    Execution,
    ExecutionAttempt,
    RecoveryDecision,
    RiskAssessment,
)
from app.db.session import get_session_factory
from app.modules.diagnosis import FailureCertainty, FailureDiagnosisService
from app.modules.execution.adapters.base import ReconciliationOutcome, VerificationOutcome
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.execution.reconciliation import ReconciliationService
from app.modules.execution.service import ExecutionService
from app.modules.execution.verification import OutcomeVerificationService

pytestmark = pytest.mark.integration

_FAKE_TEST_KEY = "sk_" + "test_" + "51LocalFakeStripeIntegrationKey001"


class _FakeStripeState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.mode: str = "ok"  # ok | hang_after_create | reject_402
        self.refunds_by_idem: dict[str, dict] = {}
        self.refunds_by_id: dict[str, dict] = {}
        self.post_count = 0
        self.last_idem_key: str | None = None


def _start_fake_stripe_server(
    state: _FakeStripeState,
) -> tuple[http.server.ThreadingHTTPServer, str]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/refunds":
                self._send_json(404, {"error": {"type": "invalid_request_error"}})
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = parse_qs(self.rfile.read(length).decode("utf-8"))
            idem_key = self.headers.get("Idempotency-Key", "")

            with state.lock:
                state.post_count += 1
                state.last_idem_key = idem_key
                mode = state.mode
                if mode == "reject_402":
                    self._send_json(402, {"error": {"type": "card_error"}})
                    return
                if idem_key in state.refunds_by_idem:
                    self._send_json(200, state.refunds_by_idem[idem_key])
                    return
                refund_id = f"re_3Local{uuid4().hex[:12]}"
                amount = int(body.get("amount", ["1500"])[0])
                order_id = body.get("metadata[agentguard_order_id]", ["ord-1"])[0]
                refund = {
                    "id": refund_id,
                    "status": "succeeded",
                    "amount": amount,
                    "currency": "usd",
                    "payment_intent": body.get("payment_intent", [None])[0],
                    "charge": body.get("charge", [None])[0],
                    "metadata": {"agentguard_order_id": order_id},
                }
                state.refunds_by_idem[idem_key] = refund
                state.refunds_by_id[refund_id] = refund

            if mode == "hang_after_create":
                time.sleep(12.0)
                return
            self._send_json(200, refund)

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/v1/refunds/"):
                ref_id = self.path.removeprefix("/v1/refunds/")
                with state.lock:
                    refund = state.refunds_by_id.get(ref_id)
                if refund is None:
                    self._send_json(404, {"error": {"type": "invalid_request_error"}})
                    return
                self._send_json(200, refund)
                return
            self._send_json(404, {"error": {"type": "invalid_request_error"}})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}"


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
        session.execute(delete(AgentAPIKey).where(AgentAPIKey.agent_id.in_(agent_ids)))
        session.execute(delete(Agent).where(Agent.id.in_(agent_ids)))
        session.commit()


@pytest.fixture
def fake_stripe() -> Generator[tuple[_FakeStripeState, str], None, None]:
    state = _FakeStripeState()
    server, base_url = _start_fake_stripe_server(state)
    try:
        yield state, base_url
    finally:
        server.shutdown()
        server.server_close()


def _seed_refund_action(tag: str) -> tuple[Agent, ActionRequest]:
    with get_session_factory()() as session:
        pepper = get_settings().api_key_pepper.get_secret_value()
        gen = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=pepper)
        agent = Agent(
            name=f"stripe-int-{tag}",
            environment=AgentEnvironment.DEVELOPMENT.value,
            status=AgentStatus.ACTIVE.value,
        )
        session.add(agent)
        session.flush()
        session.add(
            AgentAPIKey(
                agent_id=agent.id,
                name="stripe-int-key",
                key_prefix=gen.key_prefix,
                key_hash=gen.key_hash,
                hash_algorithm=APIKeyHashAlgorithm.HMAC_SHA256.value,
            )
        )
        action = ActionRequest(
            agent_id=agent.id,
            action_type="payment.refund",
            name="Stripe Test Refund",
            requested_payload={
                "payment_intent_id": "pi_3LocalIntent12345",
                "amount": 1500,
                "currency": "USD",
                "order_id": f"ord-{tag}",
            },
            context={},
            idempotency_key=f"stripe-caller-idem-{tag}",
            status=ActionState.APPROVED.value,
            policy_snapshot={"final_effect": "ALLOW"},
            correlation_id=f"corr-stripe-{tag}",
        )
        session.add(action)
        session.commit()
        session.refresh(agent)
        session.refresh(action)
        return agent, action


def _stripe_settings(base_url: str, *, timeout: float = 5.0) -> Settings:
    base = get_settings()
    return base.model_copy(
        update={
            "app_env": "test",
            "execution_isolation_enabled": True,
            "execution_timeout_seconds": timeout,
            "execution_grace_terminate_seconds": 0.3,
            "stripe_refund_adapter_enabled": True,
            "stripe_test_api_key": SecretStr(_FAKE_TEST_KEY),
            "stripe_api_base_url": base_url,
            "stripe_connect_timeout_seconds": 2.0,
            "stripe_read_timeout_seconds": timeout,
            "stripe_request_timeout_seconds": timeout,
        }
    )


def test_isolated_stripe_refund_succeeds_and_verifies(
    fake_stripe: tuple[_FakeStripeState, str],
) -> None:
    state, base_url = fake_stripe
    tag = uuid4().hex[:8]
    agent, action = _seed_refund_action(tag)
    try:
        settings = _stripe_settings(base_url)
        registry = build_adapter_registry(settings)
        exec_service = ExecutionService(adapter_registry=registry, settings=settings)

        with get_session_factory()() as session:
            outcome = exec_service.execute_action(session, agent=agent, action_id=action.id)
            assert outcome.response.status is ExecutionState.SUCCEEDED
            assert outcome.response.external_reference is not None
            assert outcome.response.external_reference.startswith("re_3Local")
            assert state.post_count == 1
            # Outbound key MUST be AgentGuard's internal execution key, NOT caller key.
            assert state.last_idem_key is not None
            assert state.last_idem_key.startswith("ag_exec_")
            assert state.last_idem_key != action.idempotency_key

            ver = OutcomeVerificationService(
                adapter_registry=registry,
                settings=settings,
            ).verify_execution(session, execution_id=outcome.response.id)
            assert ver.outcome is VerificationOutcome.VERIFIED
    finally:
        _cleanup([agent.id])


def test_isolated_stripe_hang_preserves_unknown_without_duplicate_refund(
    fake_stripe: tuple[_FakeStripeState, str],
) -> None:
    state, base_url = fake_stripe
    state.mode = "hang_after_create"
    tag = uuid4().hex[:8]
    agent, action = _seed_refund_action(tag)
    try:
        settings = _stripe_settings(base_url, timeout=6.0)
        registry = build_adapter_registry(settings)
        exec_service = ExecutionService(adapter_registry=registry, settings=settings)

        with get_session_factory()() as session:
            outcome = exec_service.execute_action(session, agent=agent, action_id=action.id)
            assert outcome.response.status is ExecutionState.UNKNOWN
            assert outcome.response.external_reference is None

            attempts = list(
                session.execute(
                    select(ExecutionAttempt).where(
                        ExecutionAttempt.execution_id == outcome.response.id
                    )
                )
                .scalars()
                .all()
            )
            assert attempts[0].status == ExecutionAttemptStatus.TIMEOUT.value

            diag = FailureDiagnosisService(settings=settings).diagnose_for_reviewer(
                session,
                execution_id=outcome.response.id,
            )
            assert diag.may_have_executed is True
            assert diag.certainty is FailureCertainty.POTENTIALLY_EXECUTED

            # Unknown refund ID MUST reconcile as INDETERMINATE (never ABSENT, no duplicate POST).
            rec = ReconciliationService(
                adapter_registry=registry,
                settings=settings,
            ).reconcile_execution(session, execution_id=outcome.response.id)
            assert rec.outcome is ReconciliationOutcome.INDETERMINATE
            assert rec.execution_status is ExecutionState.UNKNOWN
            assert state.post_count == 1
    finally:
        _cleanup([agent.id])


def test_isolated_stripe_402_rejection_maps_to_failed(
    fake_stripe: tuple[_FakeStripeState, str],
) -> None:
    state, base_url = fake_stripe
    state.mode = "reject_402"
    tag = uuid4().hex[:8]
    agent, action = _seed_refund_action(tag)
    try:
        settings = _stripe_settings(base_url)
        registry = build_adapter_registry(settings)
        exec_service = ExecutionService(adapter_registry=registry, settings=settings)

        with get_session_factory()() as session:
            outcome = exec_service.execute_action(session, agent=agent, action_id=action.id)
            assert outcome.response.status is ExecutionState.FAILED
            assert state.post_count == 1
    finally:
        _cleanup([agent.id])
