"""Security tests for Step 4C operator verification & recovery endpoints."""

from __future__ import annotations

import inspect
from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.core.enums import ActionState, ExecutionState
from app.db.session import get_db
from app.main import create_app
from app.modules.execution.adapters import ReconciliationOutcome, VerificationOutcome
from app.modules.execution.router import (
    reconcile_execution,
    reconcile_unknown_executions,
    sweep_stale_executions,
    verify_execution,
)
from app.modules.execution.schemas import (
    ReconcileSweepResponse,
    ReconciliationResponse,
    StaleSweepResponse,
    VerificationResponse,
)

_REVIEWER_KEY = "rev_ops_sec_key_0123456789abcdef_XYZ987"
_AGENT_KEY = f"ag_dev_123456789.{'A' * 43}"
_REVIEWER_ID = "ops-reviewer"


def _settings(*, reviewer_key: str | None = _REVIEWER_KEY) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_api_key=SecretStr(reviewer_key) if reviewer_key is not None else None,
    )


def _ops_endpoints(execution_id: str) -> list[str]:
    return [
        f"/api/v1/executions/{execution_id}/verify",
        f"/api/v1/executions/{execution_id}/reconcile",
        "/api/v1/executions/sweep-stale",
        "/api/v1/executions/reconcile-unknown",
    ]


def test_operator_routes_are_synchronous_def() -> None:
    for fn in (
        verify_execution,
        reconcile_execution,
        sweep_stale_executions,
        reconcile_unknown_executions,
    ):
        assert not inspect.iscoroutinefunction(fn)


def test_operator_endpoints_reject_agent_bearer_and_fail_closed_503() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    exec_id = str(uuid4())

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        for path in _ops_endpoints(exec_id):
            res = client.post(path, headers={"Authorization": f"Bearer {_AGENT_KEY}"})
            assert res.status_code == 401
            assert res.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"
            assert _AGENT_KEY not in res.text

    with (
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_settings(reviewer_key=None),
        ),
        TestClient(app) as client,
    ):
        for path in _ops_endpoints(exec_id):
            res = client.post(
                path,
                headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID},
            )
            assert res.status_code == 503
            assert res.json()["error"]["code"] == "REVIEWER_AUTH_NOT_CONFIGURED"


def test_operator_responses_never_expose_internal_keys_or_claim_tokens() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    exec_id = uuid4()
    action_id = uuid4()
    headers = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID}

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        patch("app.modules.execution.router._verification_service") as mock_ver,
        patch("app.modules.execution.router._reconciliation_service") as mock_rec,
        patch("app.modules.execution.router._stale_detector") as mock_stale,
        TestClient(app) as client,
    ):
        mock_ver.verify_execution.return_value = VerificationResponse(
            execution_id=exec_id,
            action_id=action_id,
            outcome=VerificationOutcome.VERIFIED,
            execution_status=ExecutionState.SUCCEEDED,
            action_status=ActionState.COMPLETED,
        )
        mock_rec.reconcile_execution.return_value = ReconciliationResponse(
            execution_id=exec_id,
            action_id=action_id,
            outcome=ReconciliationOutcome.SUCCEEDED,
            execution_status=ExecutionState.SUCCEEDED,
            action_status=ActionState.COMPLETED,
        )
        mock_stale.sweep_stale.return_value = StaleSweepResponse(
            marked_unknown_count=0, execution_ids=[]
        )
        mock_rec.reconcile_unknown.return_value = ReconcileSweepResponse(
            processed_count=0, results=[]
        )

        for path in _ops_endpoints(str(exec_id)):
            res = client.post(path, headers=headers)
            assert res.status_code == 200
            for forbidden in ("idempotency_key", "claim_token", "safe_summary", _REVIEWER_KEY):
                assert forbidden not in res.text
