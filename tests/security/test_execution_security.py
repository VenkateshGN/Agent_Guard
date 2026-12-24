"""Security tests for Step 4B Execution Controller endpoints."""

from __future__ import annotations

from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.enums import AgentEnvironment, AgentStatus, ExecutionState
from app.core.exceptions import ResourceNotFoundError
from app.db.base import utc_now
from app.db.models import Agent
from app.db.session import get_db
from app.main import create_app
from app.modules.execution.schemas import ExecutionResponse
from app.modules.gateway.dependencies import AuthenticatedAgent, get_authenticated_agent


def _agent() -> Agent:
    return Agent(
        id=uuid4(),
        name="exec-sec-agent",
        description="Security test agent",
        environment=AgentEnvironment.DEVELOPMENT.value,
        status=AgentStatus.ACTIVE.value,
    )


def test_unauthenticated_and_reviewer_key_rejected_on_execution_endpoints() -> None:
    app = create_app()
    action_id = uuid4()
    with TestClient(app) as client:
        reviewer_headers = {
            "X-Reviewer-Key": "rev_should_not_work_on_agent_routes_12345",
            "X-Reviewer-ID": "reviewer-alice",
        }
        assert (
            client.post(
                f"/api/v1/actions/{action_id}/execute", headers=reviewer_headers
            ).status_code
            == 401
        )
        assert (
            client.get(
                f"/api/v1/actions/{action_id}/execution", headers=reviewer_headers
            ).status_code
            == 401
        )
        assert (
            client.get(
                f"/api/v1/actions/{action_id}/execution/attempts", headers=reviewer_headers
            ).status_code
            == 401
        )
        assert client.get("/api/v1/executions", headers=reviewer_headers).status_code == 401


def test_execution_responses_never_leak_internal_idempotency_key_or_db_errors() -> None:
    app = create_app()
    agent = _agent()
    action_id = uuid4()
    now = utc_now()
    fake_auth = AuthenticatedAgent(agent=agent, api_key=MagicMock())
    app.dependency_overrides[get_authenticated_agent] = lambda: fake_auth
    app.dependency_overrides[get_db] = lambda: MagicMock()

    resp = ExecutionResponse(
        id=uuid4(),
        action_id=action_id,
        status=ExecutionState.SUCCEEDED,
        external_reference="mock_ref_1",
        started_at=now,
        completed_at=now,
        verified_at=None,
        result={"status": "completed"},
        error={},
        correlation_id="corr_exec_sec_1",
        idempotent_replay=False,
        created_at=now,
        updated_at=now,
    )

    with (
        patch("app.modules.execution.router._execution_service") as mock_svc,
        TestClient(app, raise_server_exceptions=False) as client,
    ):
        mock_svc.execute_action.return_value = MagicMock(response=resp, is_replay=False)
        res_ok = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": "Bearer unused"},
        )
        assert res_ok.status_code == 200
        body = res_ok.json()
        assert "idempotency_key" not in body
        assert "requested_payload" not in body
        assert "policy_snapshot" not in body
        assert body["verified_at"] is None

        # Cross-agent access -> 404
        mock_svc.get_execution.side_effect = ResourceNotFoundError(
            "Requested action was not found."
        )
        assert (
            client.get(
                f"/api/v1/actions/{action_id}/execution",
                headers={"Authorization": "Bearer unused"},
            ).status_code
            == 404
        )

        # DB failure -> generic 500 without SQL or secrets
        secret_sql = "SELECT idempotency_key FROM executions WHERE id = 'LEAK'"
        mock_svc.execute_action.side_effect = OperationalError(
            secret_sql, {}, Exception("PG_SECRET")
        )
        res_err = client.post(
            f"/api/v1/actions/{action_id}/execute",
            headers={"Authorization": "Bearer unused"},
        )
        assert res_err.status_code == 500
        assert secret_sql not in res_err.text
        assert "PG_SECRET" not in res_err.text
        assert "Traceback" not in res_err.text
