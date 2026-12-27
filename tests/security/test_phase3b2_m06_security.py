"""Regression & security tests for Week 9 Step 9C Phase 3B-2 (M-06)."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionState,
    RecoveryAction,
    RecoveryDecisionStatus,
)
from app.core.rate_limit import (
    FINANCIAL_ACTION_NAMESPACES,
    DistributedRateLimiter,
    FailMode,
    RateLimitScope,
    build_policy,
    is_financial_action,
    is_sensitive_action_type,
)
from app.core.rbac import ReviewerRole
from app.db.session import get_db
from app.main import create_app
from app.modules.approvals.dependencies import (
    AuthenticatedReviewer,
    extract_bearer_token_optional,
    get_authenticated_reviewer,
)
from app.modules.approvals.schemas import PendingApprovalListResponse
from app.modules.diagnosis.schemas import (
    DiagnosisResult,
    FailureCategory,
    FailureCertainty,
    FailureSeverity,
)
from app.modules.evaluation.schemas import EvaluationResponse
from app.modules.execution.schemas import (
    ExecutionAttemptListResponse,
    ExecutionListResponse,
    ExecutionResponse,
)
from app.modules.gateway.dependencies import AuthenticatedAgent, get_authenticated_agent
from app.modules.recovery import strategies as recovery_strategies
from app.modules.recovery.schemas import RecoveryDecisionListResponse, RecoveryDecisionResponse
from app.modules.risk import factors as risk_factors

_REV_KEY = "rev_phase3b2_test_key_0123456789ABCDEFGH"


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "app_env": "test",
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "reviewer_api_key": SecretStr(_REV_KEY),
        "reviewer_auth_mode": "hybrid",
        "oidc_issuer": "https://idp.example.test/",
        "oidc_audience": "agentguard-api",
        "oidc_jwks_url": "https://idp.example.test/.well-known/jwks.json",
        "redis_url": "redis://localhost:6379/0",
        "rate_limit_enabled": True,
        "rate_limit_window_seconds": 60,
        "rate_limit_agent_submit_limit": 2,
        "rate_limit_sensitive_submit_limit": 1,
        "rate_limit_agent_read_limit": 2,
        "rate_limit_dashboard_read_limit": 2,
        "rate_limit_auth_failure_limit": 2,
        "rate_limit_auth_failure_window_seconds": 60,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _fake_agent() -> AuthenticatedAgent:
    agent = MagicMock()
    agent.id = uuid4()
    agent.name = f"m06-agent-{uuid4().hex[:6]}"
    agent.environment = AgentEnvironment.DEVELOPMENT.value
    agent.status = AgentStatus.ACTIVE.value
    api_key = MagicMock()
    api_key.id = uuid4()
    return AuthenticatedAgent(agent=agent, api_key=api_key)


def _fake_reviewer() -> AuthenticatedReviewer:
    return AuthenticatedReviewer(
        reviewer_id=f"m06-rev-{uuid4().hex[:6]}",
        roles=frozenset({ReviewerRole.ADMIN}),
        auth_method="legacy_shared_key",
    )


def _fake_eval_response(action_id, agent_id) -> EvaluationResponse:
    return EvaluationResponse(
        action_id=action_id,
        agent_id=agent_id,
        status=ActionState.APPROVED,
        correlation_id="corr_m06_eval",
    )


def _fake_execution_response(action_id) -> ExecutionResponse:
    now = datetime.now(UTC)
    return ExecutionResponse(
        id=uuid4(),
        action_id=action_id,
        status=ExecutionState.SUCCEEDED,
        result={},
        error={},
        correlation_id="corr_m06_exec",
        created_at=now,
        updated_at=now,
    )


def _fake_diagnosis(exec_id, action_id) -> DiagnosisResult:
    return DiagnosisResult(
        execution_id=exec_id,
        action_id=action_id,
        category=FailureCategory.NETWORK_TIMEOUT,
        severity=FailureSeverity.MEDIUM,
        certainty=FailureCertainty.POTENTIALLY_EXECUTED,
        summary="timeout",
        evidence=[],
        may_have_executed=True,
        latest_attempt_number=1,
        diagnosed_at=datetime.now(UTC),
    )


def _fake_recovery_decision(exec_id, dec_id, action_id=None) -> RecoveryDecisionResponse:
    now = datetime.now(UTC)
    return RecoveryDecisionResponse(
        id=dec_id,
        execution_id=exec_id,
        action_id=action_id or uuid4(),
        execution_attempt_id=None,
        recovery_action=RecoveryAction.RECONCILE,
        status=RecoveryDecisionStatus.PENDING,
        reason="needs reconcile",
        decided_by=None,
        decided_at=None,
        created_at=now,
        updated_at=now,
    )


# ---------------------------------------------------------------------------
# A. Canonical financial namespace classification & CLOSED fail mode
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("action_type", "expected"),
    [
        ("payment.refund", True),
        ("payment.payout", True),
        ("billing.charge", True),
        ("refund.create", True),
        ("payout.send", True),
        ("invoice.issue", True),
        ("  PAYMENT.Capture  ", True),
        ("Billing.Update", True),
        ("payment.", False),
        ("payment.   ", False),
        ("payment", False),
        ("billing.", False),
        ("nonpayment.refund", False),
        ("inventory.payment", False),
        ("inventory.read", False),
        ("", False),
        (None, False),
    ],
)
def test_canonical_financial_classifier_matches_across_all_modules(
    action_type: str | None, expected: bool
) -> None:
    assert (
        frozenset({"payment", "billing", "refund", "payout", "invoice"})
        == FINANCIAL_ACTION_NAMESPACES
    )
    assert recovery_strategies.FINANCIAL_ACTION_NAMESPACES is FINANCIAL_ACTION_NAMESPACES
    assert is_financial_action(action_type) is expected
    assert is_sensitive_action_type(action_type) is expected
    assert risk_factors.is_financial_action(action_type) is expected
    assert recovery_strategies.is_financial_action(action_type) is expected


@pytest.mark.parametrize(
    "action_type",
    ["payment.refund", "billing.charge", "refund.create", "payout.send", "invoice.issue"],
)
def test_all_financial_namespaces_hit_closed_sensitive_limit_on_redis_outage(
    action_type: str,
) -> None:
    settings = _settings()
    assert build_policy(RateLimitScope.AGENT_SENSITIVE_SUBMIT, settings).fail_mode is (
        FailMode.CLOSED
    )
    broken_redis = MagicMock()
    broken_redis.script_load.side_effect = RedisConnectionError("redis down")
    limiter = DistributedRateLimiter(redis_client=broken_redis, settings=settings)

    app = create_app()
    fake_agent = _fake_agent()
    app.dependency_overrides[get_authenticated_agent] = lambda: fake_agent
    app.dependency_overrides[get_db] = lambda: MagicMock()

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=limiter),
        TestClient(app) as client,
    ):
        resp = client.post(
            "/api/v1/actions",
            headers={"Idempotency-Key": f"m06-{uuid4().hex}"},
            json={
                "action_type": action_type,
                "name": "m06-fin-test",
                "requested_payload": {"amount": 100, "currency": "USD"},
            },
        )
    assert resp.status_code == 503


# ---------------------------------------------------------------------------
# B. Live Redis rate-limit headers & 429 enforcement on all 9 endpoints
# ---------------------------------------------------------------------------


def test_all_nine_endpoints_emit_headers_and_enforce_429_with_live_redis() -> None:
    settings = _settings()
    from app.core.rate_limit.redis_client import get_redis_client

    redis_client = get_redis_client(settings)
    limiter = DistributedRateLimiter(redis_client=redis_client, settings=settings)

    action_id = uuid4()
    exec_id = uuid4()
    dec_id = uuid4()
    agent = _fake_agent()
    reviewer = _fake_reviewer()

    eval_svc = MagicMock()
    eval_out = MagicMock(response=_fake_eval_response(action_id, agent.agent.id), is_replay=False)
    eval_svc.evaluate_action.return_value = eval_out
    eval_svc.get_evaluation.return_value = _fake_eval_response(action_id, agent.agent.id)
    eval_svc.list_risk_assessments.return_value = []

    app_svc = MagicMock()
    app_svc.list_pending.return_value = PendingApprovalListResponse(
        items=[], total=0, limit=20, offset=0
    )

    exec_svc = MagicMock()
    exec_svc.get_execution.return_value = _fake_execution_response(action_id)
    exec_svc.list_attempts.return_value = ExecutionAttemptListResponse(
        action_id=action_id, execution_id=exec_id, items=[]
    )
    exec_svc.list_executions.return_value = ExecutionListResponse(
        items=[], total=0, limit=20, offset=0
    )

    rec_svc = MagicMock()
    rec_svc.list_decisions_for_agent.return_value = RecoveryDecisionListResponse(
        execution_id=exec_id, action_id=action_id, items=[]
    )
    rec_svc.get_decision_for_agent.return_value = _fake_recovery_decision(
        exec_id, dec_id, action_id
    )
    rec_svc.list_decisions_for_reviewer.return_value = RecoveryDecisionListResponse(
        execution_id=exec_id, action_id=action_id, items=[]
    )
    rec_svc.get_decision_for_reviewer.return_value = _fake_recovery_decision(
        exec_id, dec_id, action_id
    )

    app = create_app()
    app.dependency_overrides[get_authenticated_agent] = lambda: agent
    app.dependency_overrides[get_authenticated_reviewer] = lambda: reviewer
    app.dependency_overrides[get_db] = lambda: MagicMock()

    agent_key_hdr = {"Authorization": f"Bearer ag_dev_123456789.{'A' * 43}"}
    rev_hdr = {"X-Reviewer-Key": _REV_KEY, "X-Reviewer-ID": reviewer.reviewer_id}

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=limiter),
        patch("app.modules.evaluation.router._evaluation_service", eval_svc),
        patch("app.modules.approvals.router._approval_service", app_svc),
        patch("app.modules.execution.router._execution_service", exec_svc),
        patch("app.modules.recovery.router._recovery_service", rec_svc),
        patch("app.modules.recovery.router.get_settings", return_value=settings),
        patch("app.modules.recovery.router.get_authenticated_agent", return_value=agent),
        patch("app.modules.recovery.router.get_authenticated_reviewer", return_value=reviewer),
        TestClient(app) as client,
    ):
        # 1. POST /actions/{id}/evaluate (AGENT_SUBMIT, limit=2)
        for _ in range(2):
            r = client.post(f"/api/v1/actions/{action_id}/evaluate", headers=agent_key_hdr)
            assert r.status_code == 200
            assert r.headers["X-RateLimit-Limit"] == "2"
        r429 = client.post(f"/api/v1/actions/{action_id}/evaluate", headers=agent_key_hdr)
        assert r429.status_code == 429
        assert "Retry-After" in r429.headers

        # 2-7. All 6 AGENT_READ endpoints share isolated fresh agent identity (limit=2).
        agent_read_paths = [
            f"/api/v1/actions/{action_id}/evaluation",
            f"/api/v1/actions/{action_id}/risk-assessments",
            f"/api/v1/actions/{action_id}/execution",
            f"/api/v1/actions/{action_id}/execution/attempts",
            "/api/v1/executions",
            f"/api/v1/executions/{exec_id}/recovery-decisions",
            f"/api/v1/recovery-decisions/{dec_id}",
        ]
        for path in agent_read_paths:
            # Give each endpoint a fresh agent UUID so each route's 200->200->429 is tested.
            agent.agent.id = uuid4()
            for _ in range(2):
                r = client.get(path, headers=agent_key_hdr)
                assert r.status_code == 200, f"{path}: {r.status_code} {r.text}"
                assert r.headers["X-RateLimit-Limit"] == "2"
                assert "X-RateLimit-Remaining" in r.headers
                assert "X-RateLimit-Reset" in r.headers
            r429 = client.get(path, headers=agent_key_hdr)
            assert r429.status_code == 429, f"{path} expected 429, got {r429.status_code}"
            assert "Retry-After" in r429.headers

        # 8. GET /approvals/pending + reviewer branch of recovery GETs (DASHBOARD_READ, limit=2).
        reviewer_read_paths = [
            "/api/v1/approvals/pending",
            f"/api/v1/executions/{exec_id}/recovery-decisions",
            f"/api/v1/recovery-decisions/{dec_id}",
        ]
        for path in reviewer_read_paths:
            fresh_rev = _fake_reviewer()
            app.dependency_overrides[get_authenticated_reviewer] = lambda r=fresh_rev: r
            with patch(
                "app.modules.recovery.router.get_authenticated_reviewer",
                return_value=fresh_rev,
            ):
                for _ in range(2):
                    r = client.get(path, headers=rev_hdr)
                    assert r.status_code == 200, f"{path}: {r.status_code} {r.text}"
                    assert r.headers["X-RateLimit-Limit"] == "2"
                r429 = client.get(path, headers=rev_hdr)
                assert r429.status_code == 429, f"{path} expected 429, got {r429.status_code}"
                assert "Retry-After" in r429.headers


# ---------------------------------------------------------------------------
# C. Dual-auth hardening: missing, malformed, duplicate, ambiguous throttling
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path_template",
    [
        "/api/v1/executions/{eid}/diagnosis",
        "/api/v1/executions/{eid}/recovery-decisions",
        "/api/v1/recovery-decisions/{eid}",
    ],
)
@pytest.mark.parametrize(
    ("headers", "expected_code"),
    [
        ([], "AUTHENTICATION_REQUIRED"),
        ([("authorization", "Basic dXNlcjpwYXNz")], "INVALID_REVIEWER_CREDENTIALS"),
        ([("authorization", "Bearer ")], "INVALID_REVIEWER_CREDENTIALS"),
        ([("authorization", "Bearer bad\x00token")], "INVALID_REVIEWER_CREDENTIALS"),
        (
            [("authorization", "Bearer tok1"), ("authorization", "Bearer tok2")],
            "INVALID_REVIEWER_CREDENTIALS",
        ),
        (
            [
                ("authorization", f"Bearer ag_dev_123.{'A' * 43}"),
                ("x-reviewer-key", _REV_KEY),
            ],
            "AMBIGUOUS_AUTH_HEADERS",
        ),
        (
            [
                ("authorization", f"Bearer ag_dev_123.{'A' * 43}"),
                ("x-reviewer-id", "reviewer-alice"),
            ],
            "AMBIGUOUS_AUTH_HEADERS",
        ),
    ],
)
def test_dual_auth_endpoints_throttle_invalid_and_ambiguous_headers(
    path_template: str,
    headers: list[tuple[str, str]],
    expected_code: str,
) -> None:
    settings = _settings(rate_limit_auth_failure_limit=2)
    from app.core.rate_limit.redis_client import get_redis_client

    redis_client = get_redis_client(settings)
    # Isolate client IP bucket per parametrized case.
    ip_tag = f"198.51.100.{abs(hash((path_template, tuple(headers)))) % 200 + 1}"
    limiter = DistributedRateLimiter(redis_client=redis_client, settings=settings)

    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    path = path_template.format(eid=uuid4())

    with (
        patch("app.core.rate_limit.dependencies.get_rate_limiter", return_value=limiter),
        patch("app.core.rate_limit.dependencies.client_ip_identifier", return_value=f"ip:{ip_tag}"),
        patch("app.modules.diagnosis.router.get_settings", return_value=settings),
        patch("app.modules.recovery.router.get_settings", return_value=settings),
        patch("app.modules.approvals.dependencies.get_settings", return_value=settings),
        TestClient(app) as client,
    ):
        for _ in range(2):
            r = client.get(path, headers=headers)
            assert r.status_code == 401
            assert r.json()["error"]["code"] == expected_code
        r429 = client.get(path, headers=headers)
        assert r429.status_code == 429


def test_extract_bearer_token_optional_rejects_control_chars_and_duplicates() -> None:
    req = MagicMock()
    req.headers.getlist.return_value = ["Bearer tok\x01val"]
    with pytest.raises(Exception) as exc_info:
        extract_bearer_token_optional(req)
    assert getattr(exc_info.value, "status_code", None) == 401

    req.headers.getlist.return_value = ["Bearer a", "Bearer b"]
    with pytest.raises(Exception) as exc_info2:
        extract_bearer_token_optional(req)
    assert getattr(exc_info2.value, "status_code", None) == 401


# ---------------------------------------------------------------------------
# D. Agent POST /recovery-decisions receives AGENT_SUBMIT (not REVIEWER_RECOVERY)
# ---------------------------------------------------------------------------


def test_agent_create_recovery_decision_uses_agent_submit_scope() -> None:
    exec_id = uuid4()
    dec_id = uuid4()
    agent = _fake_agent()
    rec_svc = MagicMock()
    rec_svc.create_decision.return_value = _fake_recovery_decision(exec_id, dec_id)
    app = create_app()
    app.dependency_overrides[get_authenticated_agent] = lambda: agent
    app.dependency_overrides[get_db] = lambda: MagicMock()

    enforce_spy = MagicMock()
    with (
        patch("app.modules.recovery.router.enforce_rate_limit", enforce_spy),
        patch("app.modules.recovery.router._recovery_service", rec_svc),
        TestClient(app) as client,
    ):
        resp = client.post(
            f"/api/v1/executions/{exec_id}/recovery-decisions",
            headers={"Authorization": f"Bearer ag_dev_123.{'A' * 43}"},
        )
    assert resp.status_code == 201
    enforce_spy.assert_called_once()
    assert enforce_spy.call_args.kwargs["scope"] is RateLimitScope.AGENT_SUBMIT
    assert enforce_spy.call_args.kwargs["identity"] == f"agent:{agent.agent.id}"


def test_no_assert_token_is_not_none_remains_in_app() -> None:
    from pathlib import Path

    hits = []
    for path in Path("app").rglob("*.py"):
        if "assert token is not None" in path.read_text(encoding="utf-8"):
            hits.append(str(path))
    assert hits == []
