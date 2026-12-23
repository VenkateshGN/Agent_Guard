"""Unit tests for the Week 3 Step 3E Evaluation Orchestrator service and schemas."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.exc import IntegrityError, OperationalError

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ApprovalStatus,
    AuditActorType,
    PolicyEffect,
    PolicyStatus,
    RiskLevel,
)
from app.core.exceptions import InternalServerError, ResourceNotFoundError
from app.db.base import utc_now
from app.db.models import ActionRequest, Agent, Approval, AuditEvent, RiskAssessment
from app.db.session import get_db
from app.main import create_app
from app.modules.evaluation.schemas import EvaluationResponse
from app.modules.evaluation.service import EvaluationService
from app.modules.gateway.dependencies import AuthenticatedAgent, get_authenticated_agent


def _make_settings(**overrides) -> Settings:
    defaults = {
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("x" * 40),
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _make_agent(
    *,
    environment: AgentEnvironment = AgentEnvironment.DEVELOPMENT,
    agent_id: UUID | None = None,
) -> Agent:
    return Agent(
        id=agent_id or uuid4(),
        name="eval-unit-agent",
        description="Unit test agent",
        environment=environment.value,
        status=AgentStatus.ACTIVE.value,
    )


def _make_action(
    *,
    agent: Agent,
    action_type: str = "inventory.read",
    name: str = "Read inventory",
    description: str = "Check catalog stock level",
    requested_payload: dict | None = None,
    context: dict | None = None,
    status: ActionState = ActionState.RECEIVED,
    policy_snapshot: dict | None = None,
    correlation_id: str | None = None,
) -> ActionRequest:
    now = utc_now()
    return ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type=action_type,
        name=name,
        description=description,
        requested_payload=requested_payload
        if requested_payload is not None
        else {"target": "catalog"},
        context=context if context is not None else {"request_source": "unit-test"},
        idempotency_key=f"idem-{uuid4().hex[:12]}",
        status=status.value,
        policy_snapshot=policy_snapshot,
        correlation_id=correlation_id or f"corr-{uuid4().hex[:12]}",
        created_at=now,
        updated_at=now,
    )


def _make_policy(
    *,
    action_type: str = "inventory.read",
    effect: PolicyEffect = PolicyEffect.ALLOW,
    version: int = 1,
    priority: int = 10,
    rules: dict | None = None,
    name: str | None = None,
    policy_id: UUID | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=policy_id or uuid4(),
        name=name or f"pol-{action_type}-{effect.value.lower()}",
        version=version,
        action_type=action_type,
        effect=effect.value,
        priority=priority,
        status=PolicyStatus.ACTIVE.value,
        rules=rules if rules is not None else {"schema_version": 1},
    )


def _make_service(
    *,
    action: ActionRequest | None,
    policies: list | None = None,
    settings: Settings | None = None,
    existing_risk: RiskAssessment | None = None,
    existing_approval: Approval | None = None,
    existing_audits: list[AuditEvent] | None = None,
) -> tuple[EvaluationService, MagicMock, MagicMock, MagicMock, MagicMock]:
    session = MagicMock()
    eval_repo = MagicMock()
    policy_repo = MagicMock()
    audit_repo = MagicMock()

    eval_repo.get_action_for_update.return_value = action
    eval_repo.get_action_for_agent.return_value = action
    eval_repo.get_latest_risk_assessment.return_value = existing_risk
    eval_repo.get_latest_approval.return_value = existing_approval
    eval_repo.list_risk_assessments_for_agent.return_value = (
        [existing_risk] if existing_risk is not None else []
    )
    policy_repo.list_active_policies_for_agent.return_value = policies or []
    audit_repo.list_for_action_and_agent.return_value = existing_audits or []

    def _add_risk(_session, assessment: RiskAssessment) -> RiskAssessment:
        assessment.id = uuid4()
        assessment.created_at = utc_now()
        return assessment

    def _add_approval(_session, approval: Approval) -> Approval:
        approval.id = uuid4()
        approval.created_at = utc_now()
        return approval

    eval_repo.add_risk_assessment.side_effect = _add_risk
    eval_repo.add_approval.side_effect = _add_approval

    svc = EvaluationService(
        eval_repo=eval_repo,
        policy_repo=policy_repo,
        audit_repo=audit_repo,
        settings=settings or _make_settings(),
    )
    return svc, session, eval_repo, policy_repo, audit_repo


def test_safety_failure_rejects_without_risk_approval_or_secret_leak() -> None:
    agent = _make_agent()
    raw_secret = "sk_" + "live_" + "SUPER_SECRET_SHOULD_NEVER_APPEAR_123456"
    action = _make_action(
        agent=agent,
        requested_payload={"api_key": raw_secret, "target": "catalog"},
    )
    svc, session, eval_repo, policy_repo, audit_repo = _make_service(
        action=action,
        policies=[_make_policy()],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is False
    assert outcome.response.status is ActionState.REJECTED
    assert outcome.response.safety is not None
    assert outcome.response.safety.passed is False
    assert outcome.response.safety.reason_codes
    assert outcome.response.policy is None
    assert outcome.response.risk_assessment is None
    assert outcome.response.approval is None

    policy_repo.list_active_policies_for_agent.assert_not_called()
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    assert session.commit.call_count == 1
    assert action.status == ActionState.REJECTED.value

    audit_kwargs = audit_repo.append.call_args.kwargs
    assert audit_kwargs["event_type"] == "action.safety_rejected"
    assert audit_kwargs["actor_type"] is AuditActorType.SYSTEM
    assert audit_kwargs["event_data"]["intermediate_state"] == ActionState.VALIDATING.value
    assert raw_secret not in outcome.response.model_dump_json()
    assert raw_secret not in str(audit_kwargs)


def test_policy_deny_rejects_with_snapshot_and_no_risk_or_approval() -> None:
    agent = _make_agent()
    action = _make_action(
        agent=agent,
        action_type="payment.refund",
        requested_payload={"order_id": "o-1", "amount": 2000},
    )
    deny_policy = _make_policy(
        action_type="payment.refund",
        effect=PolicyEffect.DENY,
        version=3,
        priority=1,
        rules={"schema_version": 1},
    )
    allow_policy = _make_policy(
        action_type="payment.refund",
        effect=PolicyEffect.ALLOW,
        version=1,
        priority=5,
        rules={"schema_version": 1, "max_amount": 5000},
    )
    svc, session, eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[allow_policy, deny_policy],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is False
    assert outcome.response.status is ActionState.REJECTED
    assert outcome.response.safety is not None and outcome.response.safety.passed is True
    assert outcome.response.policy is not None
    assert outcome.response.policy.decision == PolicyEffect.DENY.value
    assert outcome.response.policy.evaluated_policy_version == 3
    assert outcome.response.risk_assessment is None
    assert outcome.response.approval is None
    assert action.policy_snapshot is not None
    assert action.policy_snapshot["final_effect"] == PolicyEffect.DENY.value
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    assert session.commit.call_count == 1
    assert audit_repo.append.call_args.kwargs["event_type"] == "action.policy_denied"
    assert audit_repo.append.call_args.kwargs["actor_type"] is AuditActorType.POLICY_ENGINE


def test_no_matching_allow_policy_defaults_to_deny() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent, action_type="inventory.read")
    svc, session, eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.response.status is ActionState.REJECTED
    assert outcome.response.policy is not None
    assert outcome.response.policy.decision == PolicyEffect.DENY.value
    assert outcome.response.policy.reason_code == "NO_MATCHING_ALLOW_POLICY"
    assert outcome.response.policy.evaluated_policy_version is None
    assert outcome.response.risk_assessment is None
    assert outcome.response.approval is None
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    assert audit_repo.append.call_args.kwargs["event_type"] == "action.policy_denied"


def test_low_risk_allow_approves_atomically_without_approval_record() -> None:
    agent = _make_agent()
    action = _make_action(
        agent=agent,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli", "ticket_id": "T-1"},
    )
    allow = _make_policy(
        action_type="inventory.read",
        effect=PolicyEffect.ALLOW,
        version=2,
        rules={"schema_version": 1},
    )
    svc, session, eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[allow],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is False
    assert outcome.response.status is ActionState.APPROVED
    assert outcome.response.risk_assessment is not None
    assert outcome.response.risk_assessment.risk_score < 50
    assert outcome.response.risk_assessment.evaluated_policy_version == 2
    assert outcome.response.approval is None
    assert action.policy_snapshot is not None
    assert session.commit.call_count == 1
    eval_repo.add_risk_assessment.assert_called_once()
    eval_repo.add_approval.assert_not_called()
    assert audit_repo.append.call_args.kwargs["event_type"] == "action.approved"
    assert audit_repo.append.call_args.kwargs["event_data"]["intermediate_state"] == "VALIDATING"


def test_high_risk_allow_creates_pending_approval() -> None:
    agent = _make_agent(environment=AgentEnvironment.PRODUCTION)
    action = _make_action(
        agent=agent,
        action_type="payment.refund",
        requested_payload={
            "order_id": "ord-100",
            "amount": 1200,
            "currency": "USD",
            "target": "refunds",
        },
        context={},
    )
    allow = _make_policy(
        action_type="payment.refund",
        effect=PolicyEffect.ALLOW,
        version=4,
        rules={"schema_version": 1, "max_amount": 5000},
    )
    svc, session, eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[allow],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.response.status is ActionState.AWAITING_APPROVAL
    assert outcome.response.risk_assessment is not None
    assert 50 <= outcome.response.risk_assessment.risk_score < 80
    assert outcome.response.approval is not None
    assert outcome.response.approval.status is ApprovalStatus.PENDING
    assert outcome.response.approval.expires_at is not None
    assert outcome.response.approval.reason is not None
    eval_repo.add_risk_assessment.assert_called_once()
    eval_repo.add_approval.assert_called_once()
    assert session.commit.call_count == 1
    audit_kwargs = audit_repo.append.call_args.kwargs
    assert audit_kwargs["event_type"] == "approval.requested"
    assert "approval_id" in audit_kwargs["event_data"]


def test_require_approval_policy_uses_policy_timeout_and_reason() -> None:
    agent = _make_agent()
    action = _make_action(
        agent=agent,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli"},
    )
    req_policy = _make_policy(
        action_type="inventory.read",
        effect=PolicyEffect.REQUIRE_APPROVAL,
        version=5,
        rules={
            "schema_version": 1,
            "approval_timeout_minutes": 15,
            "approval_reason": "Manual review required for audit window.",
        },
    )
    svc, session, eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[req_policy],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.response.status is ActionState.AWAITING_APPROVAL
    assert outcome.response.approval is not None
    assert outcome.response.approval.status is ApprovalStatus.PENDING
    assert outcome.response.approval.reason == "Manual review required for audit window."
    delta = outcome.response.approval.expires_at - outcome.response.approval.requested_at
    assert timedelta(minutes=14) <= delta <= timedelta(minutes=16)
    eval_repo.add_approval.assert_called_once()
    assert audit_repo.append.call_args.kwargs["event_type"] == "approval.requested"


def test_critical_risk_escalates_without_creating_approval() -> None:
    agent = _make_agent(environment=AgentEnvironment.PRODUCTION)
    action = _make_action(
        agent=agent,
        action_type="payment.payout",
        requested_payload={
            "amount": 5000,
            "currency": "USD",
            "target": "production_ledger",
        },
        context={},
    )
    allow = _make_policy(
        action_type="payment.payout",
        effect=PolicyEffect.ALLOW,
        version=1,
        rules={"schema_version": 1},
    )
    svc, session, eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[allow],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.response.status is ActionState.ESCALATED
    assert outcome.response.risk_assessment is not None
    assert outcome.response.risk_assessment.risk_score >= 80
    assert outcome.response.risk_assessment.risk_level is RiskLevel.CRITICAL
    assert outcome.response.approval is None
    eval_repo.add_risk_assessment.assert_called_once()
    eval_repo.add_approval.assert_not_called()
    assert session.commit.call_count == 1
    assert audit_repo.append.call_args.kwargs["event_type"] == "action.escalated"


def test_custom_settings_thresholds_shared_between_policy_and_risk() -> None:
    custom = _make_settings(
        risk_medium_threshold=10,
        risk_high_threshold=20,
        risk_critical_threshold=30,
    )
    agent = _make_agent()
    action = _make_action(
        agent=agent,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli"},
    )
    allow = _make_policy(
        action_type="inventory.read",
        effect=PolicyEffect.ALLOW,
        version=1,
        rules={"schema_version": 1},
    )
    svc, session, _eval_repo, _policy_repo, _audit_repo = _make_service(
        action=action,
        policies=[allow],
        settings=custom,
    )

    with (
        patch(
            "app.modules.evaluation.service.evaluate_policies",
            wraps=__import__(
                "app.modules.policy", fromlist=["evaluate_policies"]
            ).evaluate_policies,
        ) as mock_pol,
        patch(
            "app.modules.evaluation.service.assess_risk",
            wraps=__import__("app.modules.risk", fromlist=["assess_risk"]).assess_risk,
        ) as mock_risk,
    ):
        svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert (
        mock_pol.call_args.kwargs["default_max_auto_approve_risk"]
        == custom.default_max_auto_approve_risk
    )
    assert mock_pol.call_args.kwargs["default_max_auto_approve_risk"] == 19
    risk_cfg = mock_risk.call_args.kwargs["config"]
    assert risk_cfg.medium_threshold == 10
    assert risk_cfg.high_threshold == 20
    assert risk_cfg.critical_threshold == 30


def test_winning_policy_sensitivity_forwarded_to_risk_engine() -> None:
    agent = _make_agent()
    action = _make_action(
        agent=agent,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli"},
    )
    allow = _make_policy(
        action_type="inventory.read",
        effect=PolicyEffect.ALLOW,
        version=1,
        rules={"schema_version": 1, "sensitivity": "CRITICAL"},
    )
    svc, session, _eval_repo, _policy_repo, _audit_repo = _make_service(
        action=action,
        policies=[allow],
    )

    with patch(
        "app.modules.evaluation.service.assess_risk",
        wraps=__import__("app.modules.risk", fromlist=["assess_risk"]).assess_risk,
    ) as mock_risk:
        outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert mock_risk.call_args.kwargs["explicit_sensitivity"] is RiskLevel.CRITICAL
    assert outcome.response.risk_assessment is not None
    assert outcome.response.risk_assessment.risk_score >= 25


def test_repeat_evaluate_returns_idempotent_replay_without_writes() -> None:
    agent = _make_agent()
    snapshot = {
        "final_effect": "ALLOW",
        "reason_code": "POLICY_ALLOW",
        "evaluated_policy_count": 1,
        "winning_policy_version": 2,
    }
    action = _make_action(agent=agent, status=ActionState.APPROVED, policy_snapshot=snapshot)
    existing_risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=10,
        risk_level=RiskLevel.LOW.value,
        reason="Low risk.",
        factors={"scoring_version": "rule-v1", "factors": []},
        evaluated_policy_version=2,
        created_at=utc_now(),
    )
    svc, session, eval_repo, policy_repo, audit_repo = _make_service(
        action=action,
        existing_risk=existing_risk,
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.status is ActionState.APPROVED
    assert outcome.response.safety is not None and outcome.response.safety.passed is True
    assert (
        outcome.response.policy is not None
        and outcome.response.policy.evaluated_policy_version == 2
    )
    assert (
        outcome.response.risk_assessment is not None
        and outcome.response.risk_assessment.id == existing_risk.id
    )
    policy_repo.list_active_policies_for_agent.assert_not_called()
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_pending_approval_integrity_error_rolls_back_and_replays() -> None:
    agent = _make_agent()
    action = _make_action(
        agent=agent,
        action_type="inventory.read",
        requested_payload={"target": "catalog"},
        context={"request_source": "cli"},
    )
    req_policy = _make_policy(
        action_type="inventory.read",
        effect=PolicyEffect.REQUIRE_APPROVAL,
        version=1,
        rules={"schema_version": 1},
    )
    replayed_action = _make_action(
        agent=agent,
        status=ActionState.AWAITING_APPROVAL,
        policy_snapshot={
            "final_effect": "REQUIRE_APPROVAL",
            "reason_code": "POLICY_REQUIRE_APPROVAL",
            "evaluated_policy_count": 1,
            "winning_policy_version": 1,
        },
    )
    replayed_action.id = action.id
    orig = Exception(
        "duplicate key value violates unique constraint uq_approvals_one_pending_per_action"
    )
    conflict = IntegrityError("INSERT INTO approvals ...", {}, orig)

    svc, session, eval_repo, _policy_repo, _audit_repo = _make_service(
        action=action,
        policies=[req_policy],
    )
    eval_repo.add_approval.side_effect = conflict
    eval_repo.get_action_for_agent.return_value = replayed_action

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    session.rollback.assert_called_once()
    session.commit.assert_not_called()
    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.status is ActionState.AWAITING_APPROVAL


def test_unrelated_integrity_error_raises_internal_server_error() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent)
    allow = _make_policy()
    svc, session, eval_repo, _policy_repo, _audit_repo = _make_service(
        action=action,
        policies=[allow],
    )
    orig = Exception("violates check constraint ck_other_table")
    eval_repo.add_risk_assessment.side_effect = IntegrityError("INSERT ...", {}, orig)

    with pytest.raises(InternalServerError):
        svc.evaluate_action(session, agent=agent, action_id=action.id)

    session.rollback.assert_called_once()
    session.commit.assert_not_called()


def test_audit_append_failure_rolls_back_atomically() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent)
    allow = _make_policy()
    svc, session, _eval_repo, _policy_repo, audit_repo = _make_service(
        action=action,
        policies=[allow],
    )
    audit_repo.append.side_effect = OperationalError(
        "INSERT INTO audit_events ...", {}, Exception("db down")
    )

    with pytest.raises(InternalServerError):
        svc.evaluate_action(session, agent=agent, action_id=action.id)

    session.rollback.assert_called_once()
    session.commit.assert_not_called()


def test_cross_agent_access_raises_not_found() -> None:
    agent = _make_agent()
    svc, session, _eval_repo, _policy_repo, _audit_repo = _make_service(action=None)
    missing_id = uuid4()

    with pytest.raises(ResourceNotFoundError):
        svc.evaluate_action(session, agent=agent, action_id=missing_id)
    with pytest.raises(ResourceNotFoundError):
        svc.get_evaluation(session, agent=agent, action_id=missing_id)
    with pytest.raises(ResourceNotFoundError):
        svc.list_risk_assessments(session, agent=agent, action_id=missing_id)


def test_evaluation_response_schema_omits_raw_snapshot_rules_and_payload() -> None:
    fields = set(EvaluationResponse.model_fields)
    assert "policy_snapshot" not in fields
    assert "rules" not in fields
    assert "requested_payload" not in fields
    assert "context" not in fields


def test_router_sets_correlation_and_replay_headers() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent, correlation_id="corr-orig-123456")
    resp_obj = EvaluationResponse(
        action_id=action.id,
        agent_id=agent.id,
        status=ActionState.APPROVED,
        correlation_id=action.correlation_id,
        idempotent_replay=True,
    )
    app = create_app()
    fake_auth = AuthenticatedAgent(agent=agent, api_key=MagicMock())
    app.dependency_overrides[get_authenticated_agent] = lambda: fake_auth
    app.dependency_overrides[get_db] = lambda: MagicMock()

    with patch("app.modules.evaluation.router._evaluation_service") as mock_svc:
        mock_svc.evaluate_action.return_value = SimpleNamespace(response=resp_obj, is_replay=True)
        with TestClient(app) as client:
            res = client.post(
                f"/api/v1/actions/{action.id}/evaluate",
                headers={"Authorization": "Bearer unused", "X-Correlation-ID": "corr-new-999"},
            )

    assert res.status_code == 200
    assert res.headers["X-Correlation-ID"] == "corr-orig-123456"
    assert res.headers["Idempotent-Replay"] == "true"
    body = res.json()
    assert body["idempotent_replay"] is True
    assert body["correlation_id"] == "corr-orig-123456"
    assert "policy_snapshot" not in body
    assert "requested_payload" not in body


def test_no_decimal_serialization_issue_in_risk_history_item() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent)
    risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=int(Decimal("12")),
        risk_level=RiskLevel.LOW.value,
        reason="Low risk action.",
        factors={"scoring_version": "rule-v1", "total_score": 12, "factors": []},
        evaluated_policy_version=1,
        created_at=utc_now(),
    )
    svc, session, _eval_repo, _policy_repo, _audit_repo = _make_service(
        action=action,
        existing_risk=risk,
    )
    rows = svc.list_risk_assessments(session, agent=agent, action_id=action.id)
    assert len(rows) == 1
    assert rows[0].risk_score == 12


def test_replay_safety_rejected_reconstructs_safety_summary_without_writes() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent, status=ActionState.REJECTED, policy_snapshot=None)
    safety_audit = AuditEvent(
        id=uuid4(),
        action_id=action.id,
        agent_id=agent.id,
        event_type="action.safety_rejected",
        actor_type=AuditActorType.SYSTEM.value,
        actor_id="evaluation-orchestrator",
        description="Action rejected by universal safety validation.",
        event_data={
            "previous_state": ActionState.RECEIVED.value,
            "intermediate_state": ActionState.VALIDATING.value,
            "new_state": ActionState.REJECTED.value,
            "reason_codes": ["SECRET_FIELD_DETECTED"],
            "findings": [{"code": "SECRET_FIELD_DETECTED", "path": "requested_payload.api_key"}],
        },
        correlation_id=action.correlation_id,
        created_at=utc_now(),
    )
    svc, session, eval_repo, policy_repo, audit_repo = _make_service(
        action=action,
        existing_audits=[safety_audit],
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.status is ActionState.REJECTED
    assert outcome.response.safety is not None
    assert outcome.response.safety.passed is False
    assert outcome.response.safety.reason_codes == ["SECRET_FIELD_DETECTED"]
    assert len(outcome.response.safety.findings) == 1
    assert outcome.response.safety.findings[0].code == "SECRET_FIELD_DETECTED"
    assert outcome.response.safety.findings[0].path == "requested_payload.api_key"
    assert outcome.response.policy is None
    assert outcome.response.risk_assessment is None
    assert outcome.response.approval is None
    policy_repo.list_active_policies_for_agent.assert_not_called()
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_replay_policy_denied_reconstructs_policy_summary_without_writes() -> None:
    agent = _make_agent()
    snapshot = {
        "final_effect": PolicyEffect.DENY.value,
        "reason_code": "MATCHED_DENY_POLICY",
        "evaluated_policy_count": 2,
        "winning_policy_version": 3,
    }
    action = _make_action(agent=agent, status=ActionState.REJECTED, policy_snapshot=snapshot)
    svc, session, eval_repo, policy_repo, audit_repo = _make_service(action=action)

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.status is ActionState.REJECTED
    assert outcome.response.safety is not None
    assert outcome.response.safety.passed is True
    assert outcome.response.safety.reason_codes == []
    assert outcome.response.policy is not None
    assert outcome.response.policy.decision == PolicyEffect.DENY.value
    assert outcome.response.policy.reason_code == "MATCHED_DENY_POLICY"
    assert outcome.response.policy.evaluated_policy_count == 2
    assert outcome.response.policy.evaluated_policy_version == 3
    assert outcome.response.risk_assessment is None
    assert outcome.response.approval is None
    policy_repo.list_active_policies_for_agent.assert_not_called()
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_replay_awaiting_approval_reconstructs_risk_and_approval_without_writes() -> None:
    agent = _make_agent()
    now = utc_now()
    snapshot = {
        "final_effect": PolicyEffect.REQUIRE_APPROVAL.value,
        "reason_code": "MATCHED_REQUIRE_APPROVAL_POLICY",
        "evaluated_policy_count": 1,
        "winning_policy_version": 5,
    }
    action = _make_action(
        agent=agent,
        status=ActionState.AWAITING_APPROVAL,
        policy_snapshot=snapshot,
    )
    existing_risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=62,
        risk_level=RiskLevel.HIGH.value,
        reason="High risk financial refund.",
        factors={"scoring_version": "rule-v1", "factors": []},
        evaluated_policy_version=5,
        created_at=now,
    )
    existing_approval = Approval(
        id=uuid4(),
        action_id=action.id,
        status=ApprovalStatus.PENDING.value,
        requested_at=now,
        expires_at=now + timedelta(minutes=30),
        reason="Human approval required by policy.",
        created_at=now,
        updated_at=now,
    )
    svc, session, eval_repo, policy_repo, audit_repo = _make_service(
        action=action,
        existing_risk=existing_risk,
        existing_approval=existing_approval,
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.status is ActionState.AWAITING_APPROVAL
    assert outcome.response.safety is not None and outcome.response.safety.passed is True
    assert outcome.response.policy is not None
    assert outcome.response.policy.decision == PolicyEffect.REQUIRE_APPROVAL.value
    assert outcome.response.policy.evaluated_policy_version == 5
    assert outcome.response.risk_assessment is not None
    assert outcome.response.risk_assessment.id == existing_risk.id
    assert outcome.response.risk_assessment.risk_score == 62
    assert outcome.response.approval is not None
    assert outcome.response.approval.id == existing_approval.id
    assert outcome.response.approval.status is ApprovalStatus.PENDING
    assert outcome.response.approval.reason == "Human approval required by policy."
    policy_repo.list_active_policies_for_agent.assert_not_called()
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_replay_escalated_reconstructs_critical_risk_without_approval_or_writes() -> None:
    agent = _make_agent(environment=AgentEnvironment.PRODUCTION)
    now = utc_now()
    snapshot = {
        "final_effect": PolicyEffect.ALLOW.value,
        "reason_code": "MATCHED_ALLOW_POLICY",
        "evaluated_policy_count": 1,
        "winning_policy_version": 1,
    }
    action = _make_action(agent=agent, status=ActionState.ESCALATED, policy_snapshot=snapshot)
    existing_risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=90,
        risk_level=RiskLevel.CRITICAL.value,
        reason="Critical risk payout.",
        factors={"scoring_version": "rule-v1", "factors": []},
        evaluated_policy_version=1,
        created_at=now,
    )
    svc, session, eval_repo, policy_repo, audit_repo = _make_service(
        action=action,
        existing_risk=existing_risk,
    )

    outcome = svc.evaluate_action(session, agent=agent, action_id=action.id)

    assert outcome.is_replay is True
    assert outcome.response.idempotent_replay is True
    assert outcome.response.status is ActionState.ESCALATED
    assert outcome.response.safety is not None and outcome.response.safety.passed is True
    assert outcome.response.policy is not None
    assert outcome.response.policy.decision == PolicyEffect.ALLOW.value
    assert outcome.response.policy.evaluated_policy_version == 1
    assert outcome.response.risk_assessment is not None
    assert outcome.response.risk_assessment.id == existing_risk.id
    assert outcome.response.risk_assessment.risk_level is RiskLevel.CRITICAL
    assert outcome.response.approval is None
    policy_repo.list_active_policies_for_agent.assert_not_called()
    eval_repo.add_risk_assessment.assert_not_called()
    eval_repo.add_approval.assert_not_called()
    audit_repo.append.assert_not_called()
    session.commit.assert_not_called()


def test_final_commit_failure_rolls_back_and_raises_internal_server_error() -> None:
    agent = _make_agent()
    action = _make_action(agent=agent)
    allow = _make_policy()
    svc, session, _eval_repo, _policy_repo, _audit_repo = _make_service(
        action=action,
        policies=[allow],
    )
    session.commit.side_effect = OperationalError("COMMIT", {}, Exception("connection dropped"))

    with pytest.raises(InternalServerError):
        svc.evaluate_action(session, agent=agent, action_id=action.id)

    session.commit.assert_called_once()
    session.rollback.assert_called_once()
