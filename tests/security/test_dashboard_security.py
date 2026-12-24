"""Security tests for Week 6 Step 6C read-only /api/v1/dashboard endpoints."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch
from uuid import uuid4

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.db.session import get_db
from app.main import create_app
from app.modules.dashboard.router import (
    get_action_detail,
    get_agent_detail,
    get_execution_detail,
    get_execution_diagnosis,
    get_overview,
    get_recovery_decision_detail,
    list_actions,
    list_agents,
    list_approvals,
    list_audit_events,
    list_executions,
    list_recovery_decisions,
)

_REVIEWER_KEY = "rev_dashboard_sec_key_0123456789abcdef_XYZ"
_REVIEWER_ID = "sec-dashboard-reviewer"
_AGENT_KEY = f"ag_dev_123456789.{'A' * 43}"

_EXPECTED_PATHS = (
    "/api/v1/dashboard/overview",
    "/api/v1/dashboard/agents",
    "/api/v1/dashboard/agents/{agent_id}",
    "/api/v1/dashboard/actions",
    "/api/v1/dashboard/actions/{action_id}",
    "/api/v1/dashboard/approvals",
    "/api/v1/dashboard/executions",
    "/api/v1/dashboard/executions/{execution_id}",
    "/api/v1/dashboard/executions/{execution_id}/diagnosis",
    "/api/v1/dashboard/recovery-decisions",
    "/api/v1/dashboard/recovery-decisions/{decision_id}",
    "/api/v1/dashboard/audit-events",
)


def _settings(*, reviewer_key: str | None = _REVIEWER_KEY) -> Settings:
    return Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_api_key=SecretStr(reviewer_key) if reviewer_key is not None else None,
    )


def test_all_12_dashboard_routes_are_sync_get_only() -> None:
    app = create_app()
    paths = app.openapi()["paths"]
    for path in _EXPECTED_PATHS:
        assert path in paths, f"Missing route: {path}"
        assert set(paths[path].keys()) == {"get"}, f"Non-GET method registered on {path}"

    handlers = (
        get_overview,
        list_agents,
        get_agent_detail,
        list_actions,
        get_action_detail,
        list_approvals,
        list_executions,
        get_execution_detail,
        get_execution_diagnosis,
        list_recovery_decisions,
        get_recovery_decision_detail,
        list_audit_events,
    )
    for fn in handlers:
        assert not inspect.iscoroutinefunction(fn), f"Handler must be synchronous def: {fn}"


def test_dashboard_auth_isolation_and_fail_closed_503() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        for path in (
            "/api/v1/dashboard/overview",
            "/api/v1/dashboard/agents",
            "/api/v1/dashboard/actions",
            "/api/v1/dashboard/audit-events",
        ):
            # Missing credentials -> 401.
            r_missing = client.get(path)
            assert r_missing.status_code == 401
            assert r_missing.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"

            # Wrong reviewer key -> 401.
            r_bad = client.get(
                path,
                headers={"X-Reviewer-Key": "wrong_key", "X-Reviewer-ID": _REVIEWER_ID},
            )
            assert r_bad.status_code == 401
            assert r_bad.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"

            # Agent Bearer token MUST be rejected (no reviewer auth).
            r_agent = client.get(
                path,
                headers={"Authorization": f"Bearer {_AGENT_KEY}"},
            )
            assert r_agent.status_code == 401
            assert r_agent.json()["error"]["code"] == "INVALID_REVIEWER_CREDENTIALS"

        # Valid key without X-Reviewer-ID -> 422.
        r_no_id = client.get(
            "/api/v1/dashboard/overview",
            headers={"X-Reviewer-Key": _REVIEWER_KEY},
        )
        assert r_no_id.status_code == 422

        # Valid key with invalid X-Reviewer-ID -> 422 (must not echo bad value).
        bad_id = "bad id with spaces!"
        r_bad_id = client.get(
            "/api/v1/dashboard/overview",
            headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": bad_id},
        )
        assert r_bad_id.status_code == 422
        assert bad_id not in r_bad_id.text

    # Unconfigured REVIEWER_API_KEY fails closed with HTTP 503.
    with (
        patch(
            "app.modules.approvals.dependencies.get_settings",
            return_value=_settings(reviewer_key=None),
        ),
        TestClient(app) as client,
    ):
        r_503 = client.get(
            "/api/v1/dashboard/overview",
            headers={"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID},
        )
        assert r_503.status_code == 503
        assert r_503.json()["error"]["code"] == "REVIEWER_AUTH_NOT_CONFIGURED"


def test_dashboard_rejects_invalid_pagination_uuid_and_date_range() -> None:
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()
    headers = {"X-Reviewer-Key": _REVIEWER_KEY, "X-Reviewer-ID": _REVIEWER_ID}

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=_settings()),
        TestClient(app) as client,
    ):
        assert client.get("/api/v1/dashboard/agents?limit=0", headers=headers).status_code == 422
        assert client.get("/api/v1/dashboard/agents?limit=101", headers=headers).status_code == 422
        assert client.get("/api/v1/dashboard/agents?offset=-1", headers=headers).status_code == 422
        assert client.get("/api/v1/dashboard/agents/not-a-uuid", headers=headers).status_code == 422
        assert (
            client.get("/api/v1/dashboard/actions/not-a-uuid", headers=headers).status_code == 422
        )
        assert (
            client.get("/api/v1/dashboard/executions/not-a-uuid", headers=headers).status_code
            == 422
        )
        assert (
            client.get(
                "/api/v1/dashboard/recovery-decisions/not-a-uuid", headers=headers
            ).status_code
            == 422
        )

        # Inverted date range -> 422 INVALID_DATE_RANGE.
        later = datetime(2026, 6, 2, 0, 0, 0, tzinfo=UTC).isoformat()
        earlier = datetime(2026, 6, 1, 0, 0, 0, tzinfo=UTC).isoformat()
        r_inv = client.get(
            "/api/v1/dashboard/actions",
            params={"created_from": later, "created_to": earlier},
            headers=headers,
        )
        assert r_inv.status_code == 422
        assert r_inv.json()["error"]["code"] == "INVALID_DATE_RANGE"

        # Unknown UUID format is valid UUID -> 404 when not found.
        mock_db = MagicMock()
        mock_db.get.return_value = None
        app.dependency_overrides[get_db] = lambda: mock_db
        assert client.get(f"/api/v1/dashboard/agents/{uuid4()}", headers=headers).status_code == 404
