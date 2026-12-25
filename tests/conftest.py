"""Shared pytest fixtures for AgentGuard unit and integration tests."""

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.db.session import dispose_engine


def _env_file_has_key(key: str) -> bool:
    """Return True when the repo .env file defines a non-commented KEY= entry."""
    env_file = Path(__file__).resolve().parents[1] / ".env"
    if not env_file.exists():
        return False
    prefix = f"{key}="
    return any(
        line.strip().startswith(prefix)
        for line in env_file.read_text(encoding="utf-8").splitlines()
    )


# Always run tests in test mode; only fall back to non-secret dummy values when neither the
# process environment nor .env provides them (so integration tests use the real .env DB URL).
os.environ.setdefault("APP_ENV", "test")
if not os.environ.get("DATABASE_URL") and not _env_file_has_key("DATABASE_URL"):
    os.environ["DATABASE_URL"] = (
        "postgresql+psycopg://test_user:test_pass@localhost:5433/agentguard_test"
    )
if not os.environ.get("API_KEY_PEPPER") and not _env_file_has_key("API_KEY_PEPPER"):
    os.environ["API_KEY_PEPPER"] = "test-only-non-secret-pepper-value-minimum-32-chars"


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


@pytest.fixture(autouse=True)
def _clean_rate_limit_keys() -> Generator[None, None, None]:
    """Delete ONLY namespaced rate-limit keys (ag:rl:v1:*) between tests when Redis is up."""
    from redis.exceptions import RedisError

    from app.core.rate_limit.policies import RATE_LIMIT_KEY_NAMESPACE
    from app.core.rate_limit.redis_client import get_redis_client

    def _purge() -> None:
        try:
            rl_client = get_redis_client(get_settings())
            keys = list(rl_client.scan_iter(match=f"{RATE_LIMIT_KEY_NAMESPACE}:*", count=200))
            if keys:
                rl_client.delete(*keys)
        except (RedisError, OSError):
            pass

    _purge()
    yield
    _purge()
