"""Security tests for Week 5 Step 5E RecoveryDecisionService API endpoints."""

from __future__ import annotations

import inspect
from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.db.session import get_db
from app.main import create_app
from app.modules.recovery.router import (
    approve_recovery_decision,
    cancel_recovery_decision,
    create_recovery_decision,
    deny_recovery_decision,
    execute_recovery_decision,
    get_recovery_decision,
    list_recovery_decisions,
)

_REVIEWER_KEY = "rev_step5e_sec_key_0123456789abcdef_XYZ"
_REVIEWER_ID = "sec-reviewer"
_AGENT_KEY = f"ag_dev_123456789.{'C' * 43}"


def _settings(*, reviewer_key: str | None = _REVIEWER_KEY) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_api_key=SecretStr(reviewer_key) if reviewer_key is not None else None,
    )


def test_recovery_routes_are_synchronous_def() -> None:
    for fn in (
        create_recovery_decision,
        list_recovery_decisions,
        get_recovery_decision,
        approve_recovery_decision,
        deny_recovery_decision,
        cancel_recovery_decision,
        execute_recovery_decision,
    ):
        assert not inspect.iscoroutinefunction(fn)


def test_agents_cannot_approve_deny_cancel_or_execute_and_unconfigured_fails_503() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    dec_id = uuid4()
    mutation_paths = [
        f"/api/v1/recovery-decisions/{dec_id}/approve",
        f"/api/v1/recovery-decisions/{dec_id}/deny",
        f"/api/v1/recovery-decisions/{dec_id}/cancel",
        f"/api/v1/recovery-decisions/{dec_id}/execute",
    ]

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        for path in mutation_paths:
            res = client.post(path, headers={"Authorization": f"Bearer {_AGENT_KEY}"})
            assert res.status_code == 401
            assert res.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"
            assert _AGENT_KEY not in res.text

        # Bad reviewer key rejected.
        res_bad = client.post(
            mutation_paths[0],
            headers={"X-Reviewer-Key": "wrong_key", "X-Reviewer-ID": _REVIEWER_ID},
        )
        assert res_bad.status_code == 401

        # Unauthenticated GET rejected.
        res_unauth = client.get(f"/api/v1/recovery-decisions/{dec_id}")
        assert res_unauth.status_code == 401
        assert res_unauth.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"

        # Mixed auth headers on GET rejected.
        res_mix = client.get(
            f"/api/v1/recovery-decisions/{dec_id}",
            headers={
                "Authorization": f"Bearer {_AGENT_KEY}",
                "X-Reviewer-Key": _REVIEWER_KEY,
                "X-Reviewer-ID": _REVIEWER_ID,
            },
        )
        assert res_mix.status_code == 401
        assert res_mix.json()["error"]["code"] == "AMBIGUOUS_AUTH_HEADERS"

    with (
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_settings(reviewer_key=None),
        ),
        TestClient(app) as client,
    ):
        for path in mutation_paths:
            res = client.post(
                path,
                headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID},
            )
            assert res.status_code == 503
            assert res.json()["error"]["code"] == "REVIEWER_AUTH_NOT_CONFIGURED"


def test_forged_diagnosis_or_policy_fields_rejected_by_request_schema() -> None:
    from app.modules.gateway.dependencies import get_authenticated_agent

    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    mock_auth = MagicMock()
    mock_auth.agent = MagicMock()
    app.dependency_overrides[get_authenticated_agent] = lambda: mock_auth
    with TestClient(app) as client:
        res = client.post(
            f"/api/v1/executions/{uuid4()}/recovery-decisions",
            headers={"Authorization": f"Bearer {_AGENT_KEY}"},
            json={
                "recovery_action": "RETRY",
                "policy_effect": "ALLOW",
                "diagnosis_certainty": "CONFIRMED_NO_SIDE_EFFECT",
            },
        )
        assert res.status_code == 422
