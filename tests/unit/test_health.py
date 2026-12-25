"""Unit tests for FastAPI /health (liveness) and /ready (readiness) endpoints."""

import pytest
from fastapi.testclient import TestClient

from app import main


def test_health_returns_200_independent_of_database(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """/health must return HTTP 200 even if the database check fails or raises."""

    def fail_db() -> bool:
        raise RuntimeError("Database should never be called by /health")

    monkeypatch.setattr(main, "check_database_connection", fail_db)

    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "AgentGuard"
    assert body["environment"] == "test"


def test_ready_returns_200_when_database_is_available(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """/ready returns HTTP 200 when PostgreSQL responds to SELECT 1."""
    monkeypatch.setattr(main, "check_database_connection", lambda: True)

    response = client.get("/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["redis"] in {"ok", "degraded", "unavailable"}


def test_ready_returns_503_when_database_is_unavailable(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """/ready returns HTTP 503 when PostgreSQL is unreachable."""
    monkeypatch.setattr(main, "check_database_connection", lambda: False)

    response = client.get("/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["checks"]["database"] == "unavailable"
    assert body["checks"]["redis"] in {"ok", "degraded", "unavailable"}
