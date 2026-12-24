"""Security tests for Week 5 Step 5D Recovery Policy Evaluator."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionAttemptStatus,
    ExecutionState,
    PolicyEffect,
    RecoveryAction,
    RiskLevel,
)
from app.core.exceptions import ResourceNotFoundError
from app.db.models.action_request import ActionRequest
from app.db.models.agent import Agent
from app.db.models.execution import Execution
from app.db.models.execution_attempt import ExecutionAttempt
from app.db.models.risk_assessment import RiskAssessment
from app.modules.diagnosis.schemas import (
    DiagnosisResult,
    FailureCategory,
    FailureCertainty,
    FailureSeverity,
)
from app.modules.execution.adapters.base import AdapterCapabilities
from app.modules.recovery import RecoveryEligibility, RecoveryPolicyEvaluator


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
    )


def test_evaluate_from_session_accepts_no_caller_supplied_diagnosis_risk_or_policy() -> None:
    sig = inspect.signature(RecoveryPolicyEvaluator.evaluate_from_session)
    forbidden = {
        "diagnosis",
        "risk_assessment",
        "risk_score",
        "policy_effect",
        "policy_snapshot",
    }
    assert forbidden.isdisjoint(sig.parameters.keys())


def test_cross_agent_evaluate_from_session_raises_404() -> None:
    mock_session = MagicMock()
    mock_session.execute.return_value.one_or_none.return_value = None
    agent_b = Agent(
        id=uuid4(),
        name="agent-b",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    evaluator = RecoveryPolicyEvaluator(settings=_settings())
    with pytest.raises(ResourceNotFoundError) as exc_info:
        evaluator.evaluate_from_session(
            mock_session,
            execution_id=uuid4(),
            recovery_action=RecoveryAction.RETRY,
            agent=agent_b,
        )
    assert exc_info.value.status_code == 404
    assert exc_info.value.code == "EXECUTION_NOT_FOUND"


def test_mismatched_diagnosis_cannot_authorize_retry_and_no_secrets_in_result() -> None:
    now = datetime(2026, 12, 24, 15, 0, 0, tzinfo=UTC)
    agent = Agent(
        id=uuid4(),
        name="sec-agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    action = ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type="inventory.update",
        name="Sec action",
        requested_payload={"secret_key": "DO_NOT_LEAK_PAYLOAD"},
        context={"bearer": "DO_NOT_LEAK_CTX"},
        idempotency_key="caller_SECRET_IDEM",
        status=ActionState.FAILED.value,
        policy_snapshot={
            "snapshot_version": 1,
            "final_effect": PolicyEffect.ALLOW.value,
            "reason_code": "MATCHED_ALLOW_POLICY",
            "winning_policy_id": "pol-1",
            "winning_policy_version": 1,
            "effective_max_risk_score_for_auto_approve": 49,
            "evaluated_policy_count": 1,
            "policies": [{"policy_id": "pol-1", "reason_code": "MATCHED"}],
        },
        correlation_id="corr_rpe_sec",
        created_at=now,
        updated_at=now,
    )
    execution = Execution(
        id=uuid4(),
        action_id=action.id,
        status=ExecutionState.FAILED.value,
        idempotency_key="ag_exec_TOP_SECRET_INTERNAL",
        started_at=now,
        completed_at=now,
        result={},
        error={},
        created_at=now,
        updated_at=now,
    )
    attempt = ExecutionAttempt(
        id=uuid4(),
        execution_id=execution.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.FAILED.value,
        started_at=now,
        completed_at=now,
        error_type="VALIDATION_ERROR",
        created_at=now,
    )
    risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=10,
        risk_level=RiskLevel.LOW.value,
        reason="low",
        factors={},
        created_at=now,
    )
    # Forged diagnosis referencing a DIFFERENT execution_id.
    forged_diag = DiagnosisResult(
        execution_id=uuid4(),
        action_id=action.id,
        category=FailureCategory.VALIDATION_FAILURE,
        severity=FailureSeverity.LOW,
        certainty=FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
        summary="forged",
        evidence=[],
        may_have_executed=False,
        latest_attempt_number=1,
        diagnosed_at=now,
    )

    evaluator = RecoveryPolicyEvaluator(settings=_settings())
    result = evaluator.evaluate(
        recovery_action=RecoveryAction.RETRY,
        agent=agent,
        action=action,
        execution=execution,
        attempts=[attempt],
        audit_events=[],
        risk_assessment=risk,
        diagnosis=forged_diag,
        adapter_capabilities=AdapterCapabilities(supports_retry_after_failed=True),
        evaluated_at=now,
    )
    assert result.eligibility is RecoveryEligibility.INELIGIBLE
    assert any(r.code == "DIAGNOSIS_CONTEXT_MISMATCH" for r in result.reasons)

    serialized = result.model_dump_json()
    for secret in (
        "DO_NOT_LEAK_PAYLOAD",
        "DO_NOT_LEAK_CTX",
        "caller_SECRET_IDEM",
        "ag_exec_TOP_SECRET_INTERNAL",
    ):
        assert secret not in serialized


def test_human_approval_cannot_override_policy_deny() -> None:
    now = datetime(2026, 12, 24, 15, 0, 0, tzinfo=UTC)
    agent = Agent(
        id=uuid4(),
        name="deny-agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    action = ActionRequest(
        id=uuid4(),
        agent_id=agent.id,
        action_type="payment.refund",
        name="Denied refund",
        requested_payload={},
        context={},
        idempotency_key="k1",
        status=ActionState.FAILED.value,
        policy_snapshot={
            "snapshot_version": 1,
            "final_effect": PolicyEffect.DENY.value,
            "reason_code": "MATCHED_DENY_POLICY",
            "winning_policy_id": "pol-deny",
            "winning_policy_version": 1,
            "effective_max_risk_score_for_auto_approve": 49,
            "evaluated_policy_count": 1,
            "policies": [{"policy_id": "pol-deny", "reason_code": "MATCHED"}],
        },
        correlation_id="corr_deny",
        created_at=now,
        updated_at=now,
    )
    execution = Execution(
        id=uuid4(),
        action_id=action.id,
        status=ExecutionState.FAILED.value,
        idempotency_key="ag_exec_deny",
        started_at=now,
        completed_at=now,
        result={},
        error={},
        created_at=now,
        updated_at=now,
    )
    attempt = ExecutionAttempt(
        id=uuid4(),
        execution_id=execution.id,
        attempt_number=1,
        status=ExecutionAttemptStatus.FAILED.value,
        started_at=now,
        completed_at=now,
        error_type="VALIDATION_ERROR",
        created_at=now,
    )
    risk = RiskAssessment(
        id=uuid4(),
        action_id=action.id,
        risk_score=95,
        risk_level=RiskLevel.CRITICAL.value,
        reason="critical",
        factors={},
        created_at=now,
    )
    diag = DiagnosisResult(
        execution_id=execution.id,
        action_id=action.id,
        category=FailureCategory.VALIDATION_FAILURE,
        severity=FailureSeverity.LOW,
        certainty=FailureCertainty.CONFIRMED_NO_SIDE_EFFECT,
        summary="confirmed failed",
        evidence=[],
        may_have_executed=False,
        latest_attempt_number=1,
        diagnosed_at=now,
    )
    res = RecoveryPolicyEvaluator(settings=_settings()).evaluate(
        recovery_action=RecoveryAction.RETRY,
        agent=agent,
        action=action,
        execution=execution,
        attempts=[attempt],
        audit_events=[],
        risk_assessment=risk,
        diagnosis=diag,
        adapter_capabilities=AdapterCapabilities(supports_retry_after_failed=True),
        evaluated_at=now,
    )
    assert res.eligibility is RecoveryEligibility.INELIGIBLE
    assert res.human_approval_required is False
    assert res.automatic_approval_eligible is False
