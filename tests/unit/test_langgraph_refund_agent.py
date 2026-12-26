"""Unit tests for examples/langgraph_refund_agent/ covering all Step 8B contracts."""

from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SDK_DIR = str(_ROOT / "sdk" / "python")
for _path in (str(_ROOT), _SDK_DIR):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from agentguard import AgentGuardClient  # noqa: E402

from examples.langgraph_refund_agent import (  # noqa: E402
    RefundAgentConfig,
    RefundAgentRunner,
    RefundRequest,
    RefundTool,
    build_refund_agent,
    inspect_unknown_outcome,
    redact_sensitive_text,
)
from integrations.langgraph import ProtectedExecutionBypassError, ProtectedToolOutcome  # noqa: E402

_SYNTHETIC_AGENT_KEY = "ag_dev_" + "123456789." + ("K" * 43)
_NOW = "2026-12-25T15:00:00+00:00"


def _agent_me_payload(agent_id: str) -> dict:
    return {
        "id": agent_id,
        "name": "demo-refund-agent",
        "description": "External LangGraph refund agent",
        "environment": "development",
        "status": "ACTIVE",
        "api_key": {
            "id": str(uuid4()),
            "name": "initial-key",
            "key_prefix": "ag_dev_123456789",
            "expires_at": None,
            "last_used_at": _NOW,
        },
        "created_at": _NOW,
    }


def _action_payload(
    *,
    action_id: str,
    agent_id: str,
    status: str,
    idem_key: str,
    correlation_id: str,
    replay: bool = False,
) -> dict:
    return {
        "id": action_id,
        "agent_id": agent_id,
        "action_type": "payment.refund",
        "name": "Customer Refund",
        "description": "Refund request",
        "requested_payload": {"order_id": "ORD-1", "amount": 2500, "currency": "USD"},
        "context": {"source": "langgraph_refund_agent"},
        "idempotency_key": idem_key,
        "status": status,
        "correlation_id": correlation_id,
        "idempotent_replay": replay,
        "created_at": _NOW,
        "updated_at": _NOW,
    }


def _base_state(idem_key: str = "refund-unit-001") -> dict:
    return {
        "customer_request": "Refund ORD-1",
        "order_id": "ORD-1",
        "amount": 2500,
        "currency": "USD",
        "payment_intent_id": "pi_demo_123456",
        "reason": "requested_by_customer",
        "idempotency_key": idem_key,
    }


def test_refund_tool_has_no_local_callable_and_no_stripe_imports() -> None:
    sig = inspect.signature(RefundTool.__init__)
    assert set(sig.parameters) == {"self", "client"}

    module_dir = _ROOT / "examples" / "langgraph_refund_agent"
    for py_file in module_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "import stripe" not in text
        assert "from stripe" not in text
        assert "from app.db" not in text
        assert "DATABASE_URL" not in text or "NEVER reads" in text
        assert "STRIPE_TEST_API_KEY" not in text or "NEVER reads" in text


def test_config_and_redaction_never_expose_secrets() -> None:
    cfg = RefundAgentConfig(
        base_url="http://127.0.0.1:8000/",
        api_key=_SYNTHETIC_AGENT_KEY,
        timeout_seconds=10.0,
        poll_interval_seconds=0.1,
        max_poll_attempts=3,
    )
    assert cfg.base_url == "http://127.0.0.1:8000"
    assert _SYNTHETIC_AGENT_KEY not in repr(cfg)
    assert "[REDACTED]" in repr(cfg)

    fake_stripe = "sk_" + "test_" + "51DemoExampleNotRealValue12345"
    fake_internal_key = "ag_exec_" + "a1b2c3d4e5f6"
    dirty = (
        f"Authorization: Bearer {_SYNTHETIC_AGENT_KEY} "
        f"stripe={fake_stripe} exec={fake_internal_key}"
    )
    clean = redact_sensitive_text(dirty, extra_secrets=(_SYNTHETIC_AGENT_KEY,))
    assert _SYNTHETIC_AGENT_KEY not in clean
    assert fake_stripe not in clean
    assert fake_internal_key not in clean


def test_forbidden_credentials_blocked_from_langgraph_state() -> None:
    def _never_called(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected HTTP call: {request.method} {request.url}")

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_SYNTHETIC_AGENT_KEY,
        transport=httpx.MockTransport(_never_called),
    ) as client:
        runner = build_refund_agent(client=client)
        assert isinstance(runner, RefundAgentRunner)
        assert not hasattr(runner, "raw_graph")
        for bad_key in ("api_key", "stripe_test_api_key", "database_url", "x-reviewer-key"):
            state = _base_state()
            state[bad_key] = "should-fail-closed"
            with pytest.raises(ProtectedExecutionBypassError):
                runner.invoke(state)

        # Nested credential keys inside context must also fail closed.
        nested_state = _base_state()
        nested_state["context"] = {"nested": {"stripe_test_api_key": "should-fail-closed"}}
        with pytest.raises(ProtectedExecutionBypassError):
            runner.invoke(nested_state)


def test_public_api_does_not_export_raw_graph_builder() -> None:
    import examples.langgraph_refund_agent as pkg

    assert not hasattr(pkg, "build_refund_agent_graph")
    assert not hasattr(pkg, "invoke_refund_graph")
    assert hasattr(pkg, "build_refund_agent")
    assert hasattr(pkg, "run_refund_agent")


def test_cli_uses_protected_invocation_path(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    from examples.langgraph_refund_agent import agent as agent_mod

    monkeypatch.setenv("AGENTGUARD_API_KEY", _SYNTHETIC_AGENT_KEY)
    captured: dict = {}

    def _fake_run(**kwargs):
        captured.update(kwargs)
        return {
            "outcome": "EXECUTED",
            "action_id": "act-123",
            "idempotency_key": kwargs["initial_state"]["idempotency_key"],
        }

    monkeypatch.setattr(agent_mod, "run_refund_agent", _fake_run)
    code = agent_mod.main(
        [
            "--order-id",
            "ORD-CLI-1",
            "--amount",
            "1500",
            "--payment-intent-id",
            "pi_demo_cli_123456",
            "--idempotency-key",
            "refund-cli-001",
        ]
    )
    assert code == 0
    assert captured["initial_state"]["idempotency_key"] == "refund-cli-001"
    out = capsys.readouterr().out
    assert _SYNTHETIC_AGENT_KEY not in out
    assert json.loads(out)["outcome"] == "EXECUTED"


def test_recovery_inspection_is_read_only_unless_explicitly_opted_in() -> None:
    exec_id = str(uuid4())
    action_id = str(uuid4())
    decision_id = str(uuid4())
    calls: list[tuple[str, str]] = []
    existing: list[dict] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path.endswith("/diagnosis"):
            return httpx.Response(
                200,
                json={
                    "execution_id": exec_id,
                    "action_id": action_id,
                    "category": "NETWORK_TIMEOUT",
                    "severity": "HIGH",
                    "certainty": "POTENTIALLY_EXECUTED",
                    "summary": "Timeout; side effect possible.",
                    "evidence": [],
                    "may_have_executed": True,
                    "latest_attempt_number": 1,
                    "diagnosed_at": _NOW,
                },
            )
        if request.method == "GET" and request.url.path.endswith("/recovery-decisions"):
            return httpx.Response(
                200,
                json={"execution_id": exec_id, "action_id": action_id, "items": existing},
            )
        if request.method == "POST" and request.url.path.endswith("/recovery-decisions"):
            created = {
                "id": decision_id,
                "execution_id": exec_id,
                "action_id": action_id,
                "execution_attempt_id": None,
                "recovery_action": "RECONCILE",
                "status": "PENDING",
                "reason": "Reconcile ambiguous timeout.",
                "decided_by": None,
                "decided_at": None,
                "reason_codes": [],
                "earliest_retry_at": None,
                "created_at": _NOW,
                "updated_at": _NOW,
            }
            existing.append(created)
            return httpx.Response(201, json=created)
        raise AssertionError(f"Unexpected call: {request.method} {request.url.path}")

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_SYNTHETIC_AGENT_KEY,
        transport=httpx.MockTransport(_handler),
    ) as client:
        # Agent SDK must not expose reviewer-only recovery mutation endpoints.
        for forbidden_attr in ("approve", "deny", "cancel", "execute"):
            assert not hasattr(client.recovery, forbidden_attr)

        # Default (opt-out) performs GET only — never POST.
        summary_ro = inspect_unknown_outcome(client, execution_id=exec_id)
        assert summary_ro.diagnosis_certainty == "POTENTIALLY_EXECUTED"
        assert summary_ro.recovery_decision_id is None
        assert all(method == "GET" for method, _ in calls)

        # Explicit opt-in creates one decision when none exists.
        calls.clear()
        summary_opt = inspect_unknown_outcome(
            client, execution_id=exec_id, request_recovery_decision=True
        )
        assert summary_opt.recovery_action == "RECONCILE"
        assert summary_opt.recovery_decision_id == decision_id
        assert calls == [
            ("GET", f"/api/v1/executions/{exec_id}/diagnosis"),
            ("GET", f"/api/v1/executions/{exec_id}/recovery-decisions"),
            ("POST", f"/api/v1/executions/{exec_id}/recovery-decisions"),
        ]

        # Re-running with opt-in when a decision exists does NOT duplicate POST.
        calls.clear()
        inspect_unknown_outcome(client, execution_id=exec_id, request_recovery_decision=True)
        assert all(method == "GET" for method, _ in calls)


def test_refund_request_validation() -> None:
    valid = RefundRequest(
        order_id="ORD-100",
        amount=1500,
        currency="usd",
        payment_intent_id="pi_demo_123456",
    )
    assert valid.currency == "USD"
    with pytest.raises(ValueError):
        RefundRequest(order_id="ORD-1", amount=True, payment_intent_id="pi_demo_123456")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        RefundRequest(
            order_id="ORD-1",
            amount=100,
            payment_intent_id="pi_demo_123456",
            charge_id="ch_demo_123456",
        )


def test_agent_auth_failure_fails_closed_without_submitting() -> None:
    calls: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        return httpx.Response(
            401,
            json={"error": {"code": "INVALID_API_KEY", "message": "Invalid key."}},
        )

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_SYNTHETIC_AGENT_KEY,
        transport=httpx.MockTransport(_handler),
    ) as client:
        graph = build_refund_agent(client=client)
        result = graph.invoke(_base_state())

    assert calls == [("GET", "/api/v1/agents/me")]
    assert result["outcome"] == ProtectedToolOutcome.ERROR.value
    assert result["error"]["code"] == "INVALID_API_KEY"
    assert _SYNTHETIC_AGENT_KEY not in json.dumps(result["summary"])


def test_approval_polling_timeout_and_resumption_preserves_identity() -> None:
    agent_id = str(uuid4())
    action_id = str(uuid4())
    approval_id = str(uuid4())
    exec_id = str(uuid4())
    corr_id = "corr_unit_001"
    idem_key = "refund-resume-001"
    calls: list[tuple[str, str]] = []
    action_status = {"value": "AWAITING_APPROVAL"}
    approval_status = {"value": "PENDING"}

    def _handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/agents/me":
            return httpx.Response(200, json=_agent_me_payload(agent_id))
        if request.method == "POST" and request.url.path == "/api/v1/actions":
            assert request.headers["Idempotency-Key"] == idem_key
            return httpx.Response(
                201,
                json=_action_payload(
                    action_id=action_id,
                    agent_id=agent_id,
                    status="RECEIVED",
                    idem_key=idem_key,
                    correlation_id=corr_id,
                ),
            )
        if request.url.path == f"/api/v1/actions/{action_id}/evaluate":
            return httpx.Response(
                200,
                json={
                    "action_id": action_id,
                    "agent_id": agent_id,
                    "status": "AWAITING_APPROVAL",
                    "correlation_id": corr_id,
                    "policy": {
                        "decision": "REQUIRE_APPROVAL",
                        "reason_code": "APPROVAL_REQUIRED",
                        "evaluated_policy_count": 1,
                    },
                    "risk_assessment": {
                        "id": str(uuid4()),
                        "risk_score": 55,
                        "risk_level": "HIGH",
                        "reason": "Financial refund",
                        "created_at": _NOW,
                    },
                    "approval": {
                        "id": approval_id,
                        "status": "PENDING",
                        "requested_at": _NOW,
                    },
                },
            )
        if request.method == "GET" and request.url.path == f"/api/v1/actions/{action_id}":
            return httpx.Response(
                200,
                json=_action_payload(
                    action_id=action_id,
                    agent_id=agent_id,
                    status=action_status["value"],
                    idem_key=idem_key,
                    correlation_id=corr_id,
                ),
            )
        if (
            request.method == "GET"
            and request.url.path == f"/api/v1/actions/{action_id}/evaluation"
        ):
            return httpx.Response(
                200,
                json={
                    "action_id": action_id,
                    "agent_id": agent_id,
                    "status": action_status["value"],
                    "correlation_id": corr_id,
                    "policy": {
                        "decision": "REQUIRE_APPROVAL",
                        "reason_code": "APPROVAL_REQUIRED",
                        "evaluated_policy_count": 1,
                    },
                    "risk_assessment": {
                        "id": str(uuid4()),
                        "risk_score": 55,
                        "risk_level": "HIGH",
                        "reason": "Financial refund",
                        "created_at": _NOW,
                    },
                    "approval": {
                        "id": approval_id,
                        "status": approval_status["value"],
                        "requested_at": _NOW,
                    },
                },
            )
        if request.method == "POST" and request.url.path == f"/api/v1/actions/{action_id}/execute":
            return httpx.Response(
                200,
                json={
                    "id": exec_id,
                    "action_id": action_id,
                    "status": "SUCCEEDED",
                    "external_reference": "mock_payment_refund_unit",
                    "correlation_id": corr_id,
                    "created_at": _NOW,
                    "updated_at": _NOW,
                },
            )
        raise AssertionError(f"Unexpected call: {request.method} {request.url.path}")

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_SYNTHETIC_AGENT_KEY,
        transport=httpx.MockTransport(_handler),
    ) as client:
        sleeps: list[float] = []
        graph = build_refund_agent(
            client=client,
            wait_for_approval=True,
            max_poll_attempts=2,
            poll_interval_seconds=0.5,
            sleep_fn=sleeps.append,
        )
        first = graph.invoke(_base_state(idem_key))
        assert first["outcome"] == ProtectedToolOutcome.APPROVAL_REQUIRED.value
        assert first["action_id"] == action_id
        assert first["approval_id"] == approval_id
        assert first["approval_polls"] == 2
        assert sleeps == [0.5]
        assert not any(p.endswith("/execute") for _, p in calls)

        # Human approves out-of-band; resume graph with SAME action_id & idempotency_key.
        calls.clear()
        action_status["value"] = "APPROVED"
        approval_status["value"] = "APPROVED"
        resumed_state = _base_state(idem_key)
        resumed_state["action_id"] = action_id
        resumed = graph.invoke(resumed_state)

    assert not any(m == "POST" and p == "/api/v1/actions" for m, p in calls)
    assert resumed["action_id"] == action_id
    assert resumed["idempotency_key"] == idem_key
    assert resumed["correlation_id"] == corr_id
    assert resumed["outcome"] == ProtectedToolOutcome.EXECUTED.value
    assert resumed["execution_id"] == exec_id


def test_unknown_transport_timeout_never_blindly_retries_execute() -> None:
    agent_id = str(uuid4())
    action_id = str(uuid4())
    corr_id = "corr_timeout_unit"
    execute_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal execute_calls
        if request.url.path == "/api/v1/agents/me":
            return httpx.Response(200, json=_agent_me_payload(agent_id))
        if request.method == "POST" and request.url.path == "/api/v1/actions":
            return httpx.Response(
                201,
                json=_action_payload(
                    action_id=action_id,
                    agent_id=agent_id,
                    status="RECEIVED",
                    idem_key="refund-to-001",
                    correlation_id=corr_id,
                ),
            )
        if request.url.path == f"/api/v1/actions/{action_id}/evaluate":
            return httpx.Response(
                200,
                json={
                    "action_id": action_id,
                    "agent_id": agent_id,
                    "status": "APPROVED",
                    "correlation_id": corr_id,
                    "policy": {
                        "decision": "ALLOW",
                        "reason_code": "POLICY_ALLOWED",
                        "evaluated_policy_count": 1,
                    },
                },
            )
        if request.url.path == f"/api/v1/actions/{action_id}/execute":
            execute_calls += 1
            raise httpx.ReadTimeout("simulated timeout", request=request)
        raise AssertionError(f"Unexpected call: {request.method} {request.url.path}")

    with AgentGuardClient(
        base_url="http://127.0.0.1:8000",
        api_key=_SYNTHETIC_AGENT_KEY,
        transport=httpx.MockTransport(_handler),
    ) as client:
        graph = build_refund_agent(client=client)
        res = graph.invoke(_base_state("refund-to-001"))

    assert execute_calls == 1
    assert res["outcome"] == ProtectedToolOutcome.UNKNOWN.value
    assert res["execution_status"] == "UNKNOWN"
    assert res["action_id"] == action_id
    assert res["idempotency_key"] == "refund-to-001"
