"""Security tests for Week 5 Step 5C GET /api/v1/executions/{execution_id}/diagnosis."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import (
    ActionState,
    AgentEnvironment,
    AgentStatus,
    ExecutionAttemptStatus,
    ExecutionState,
)
from app.core.exceptions import ResourceNotFoundError
from app.db.models import ActionRequest, Agent, Execution, ExecutionAttempt
from app.db.session import get_db
from app.main import create_app
from app.modules.diagnosis.router import get_execution_diagnosis
from app.modules.diagnosis.schemas import FailureCategory, FailureCertainty
from app.modules.gateway.dependencies import AuthenticatedAgent

_REVIEWER_KEY = "rev_diag_sec_key_0123456789abcdef_XYZ"
_REVIEWER_ID = "sec-reviewer"
_AGENT_KEY = f"ag_dev_123456789.{'B' * 43}"


def _settings(*, reviewer_key: str | None = _REVIEWER_KEY) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_api_key=SecretStr(reviewer_key) if reviewer_key is not None else None,
    )


def _mock_auth_agent() -> AuthenticatedAgent:
    agent = Agent(
        id=uuid4(),
        name="sec-agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )
    return AuthenticatedAgent(agent=agent, api_key=MagicMock())


def test_diagnosis_route_is_synchronous_get_only() -> None:
    assert not inspect.iscoroutinefunction(get_execution_diagnosis)
    app = create_app()
    paths = app.openapi()["paths"]
    target = "/api/v1/executions/{execution_id}/diagnosis"
    assert target in paths
    assert set(paths[target].keys()) == {"get"}


def test_unauthenticated_and_ambiguous_auth_rejected() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    exec_id = uuid4()

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        # Missing auth -> 401.
        r_none = client.get(f"/api/v1/executions/{exec_id}/diagnosis")
        assert r_none.status_code == 401
        assert r_none.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"

        # Mixing Bearer and Reviewer headers -> 401.
        r_both = client.get(
            f"/api/v1/executions/{exec_id}/diagnosis",
            headers={
                "Authorization": f"Bearer {_AGENT_KEY}",
                "X-Reviewer-Key": _REVIEWER_KEY,
                "X-Reviewer-ID": _REVIEWER_ID,
            },
        )
        assert r_both.status_code == 401
        assert r_both.json()["error"]["code"] == "AMBIGUOUS_AUTH_HEADERS"

        # Wrong reviewer key -> 401.
        r_bad_rev = client.get(
            f"/api/v1/executions/{exec_id}/diagnosis",
            headers={"X-Reviewer-Key": "wrong_key", "X-Reviewer-ID": _REVIEWER_ID},
        )
        assert r_bad_rev.status_code == 401
        assert r_bad_rev.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"

        # Valid reviewer key without X-Reviewer-ID -> 422.
        r_no_id = client.get(
            f"/api/v1/executions/{exec_id}/diagnosis",
            headers={"X-Reviewer-Key": _REVIEWER_KEY},
        )
        assert r_no_id.status_code == 422

    # Unconfigured REVIEWER_API_KEY fails closed with 503.
    with (
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_settings(reviewer_key=None),
        ),
        TestClient(app) as client,
    ):
        r_503 = client.get(
            f"/api/v1/executions/{exec_id}/diagnosis",
            headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID},
        )
        assert r_503.status_code == 503
        assert r_503.json()["error"]["code"] == "REVIEWER_AUTH_NOT_CONFIGURED"


def test_cross_agent_returns_404_and_no_sensitive_data_leaked() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    auth = _mock_auth_agent()
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
    exec_id = uuid4()
    action_id = uuid4()

    action = ActionRequest(
        id=action_id,
        agent_id=auth.agent.id,
        action_type="payment.refund",
        name="Sec test",
        requested_payload={"card": "SECRET_CARD_NUM"},
        context={"token": "SECRET_CTX_TOK"},
        idempotency_key="caller_secret_key",
        status=ActionState.FAILED.value,
        correlation_id="corr_sec",
        created_at=now,
        updated_at=now,
    )
    execution = Execution(
        id=exec_id,
        action_id=action_id,
        status=ExecutionState.FAILED.value,
        idempotency_key="ag_exec_INTERNAL_SECRET_KEY",
        started_at=now,
        completed_at=now,
        result={},
        error={"error_message": "RAW_EXEC_ERR"},
        created_at=now,
        updated_at=now,
    )
    attempt = ExecutionAttempt(
        id=uuid4(),
        execution_id=exec_id,
        attempt_number=1,
        status=ExecutionAttemptStatus.FAILED.value,
        started_at=now,
        completed_at=now,
        request_metadata={"authorization": "Bearer SECRET_REQ"},
        response_metadata={"raw_body": "SECRET_RESP"},
        error_type="VALIDATION_ERROR",
        error_message="RAW_ATTEMPT_EXCEPTION_STR",
        created_at=now,
    )

    with (
        patch("app.modules.diagnosis.router.get_authenticated_agent", return_value=auth),
        patch("app.modules.diagnosis.router._diagnosis_service._repo") as mock_repo,
        TestClient(app) as client,
    ):
        mock_repo.get_execution_and_action_for_agent.return_value = (execution, action)
        mock_repo.list_attempts_for_execution.return_value = [attempt]
        mock_repo.list_audit_events_for_execution.return_value = []

        r_ok = client.get(
            f"/api/v1/executions/{exec_id}/diagnosis",
            headers={"Authorization": f"Bearer {_AGENT_KEY}"},
        )
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["category"] == FailureCategory.VALIDATION_FAILURE.value
        assert body["certainty"] == FailureCertainty.CONFIRMED_NO_SIDE_EFFECT.value
        for secret in (
            "SECRET_CARD_NUM",
            "SECRET_CTX_TOK",
            "caller_secret_key",
            "ag_exec_INTERNAL_SECRET_KEY",
            "RAW_EXEC_ERR",
            "SECRET_REQ",
            "SECRET_RESP",
            "RAW_ATTEMPT_EXCEPTION_STR",
            _AGENT_KEY,
        ):
            assert secret not in r_ok.text

        # Cross-agent returns 404.
        mock_repo.get_execution_and_action_for_agent.side_effect = None
        mock_repo.get_execution_and_action_for_agent.return_value = None
        r_404 = client.get(
            f"/api/v1/executions/{uuid4()}/diagnosis",
            headers={"Authorization": f"Bearer {_AGENT_KEY}"},
        )
        assert r_404.status_code == 404
        assert r_404.json()["error"]["code"] == "EXECUTION_NOT_FOUND"

    # Also verify reviewer 404 on unknown execution.
    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch(
            "app.modules.diagnosis.router._diagnosis_service.diagnose_for_reviewer",
            side_effect=ResourceNotFoundError(
                "Execution was not found.", code="EXECUTION_NOT_FOUND"
            ),
        ),
        TestClient(app) as client,
    ):
        r_rev_404 = client.get(
            f"/api/v1/executions/{uuid4()}/diagnosis",
            headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID},
        )
        assert r_rev_404.status_code == 404
