"""Shared pytest fixtures for AgentGuard unit tests."""

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.session import dispose_engine


def _env_file_has_database_url() -> bool:
    """Return True when the repo .env file defines a non-commented DATABASE_URL entry."""
    env_file = Path(__file__).resolve().parents[1] / ".env"
    if not env_file.exists():
        return False
    return any(
        line.strip().startswith("DATABASE_URL=")
        for line in env_file.read_text(encoding="utf-8").splitlines()
    )


# Always run tests in test mode; only fall back to a dummy DATABASE_URL when neither the
# process environment nor .env provides one (so integration tests use the real .env DB URL).
os.environ.setdefault("APP_ENV", "test")
if not os.environ.get("DATABASE_URL") and not _env_file_has_database_url():
    os.environ["DATABASE_URL"] = (
        "postgresql+psycopg://test_user:test_pass@localhost:5433/agentguard_test"
    )


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    """Return a FastAPI TestClient wired to a fresh application instance."""
    from app.main import create_app

    get_settings.cache_clear()
    dispose_engine()
    application = create_app()
    with TestClient(application) as test_client:
        yield test_client
    dispose_engine()
    get_settings.cache_clear()
