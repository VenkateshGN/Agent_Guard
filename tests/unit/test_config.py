"""Unit tests for Pydantic Settings configuration loading and validation."""

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings

TEST_PEPPER = "unit-test-pepper-value-at-least-32-characters-long"
TEST_DB_URL = "postgresql+psycopg://agentguard:secret@localhost:5433/agentguard"


def test_settings_loads_valid_postgresql_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid PostgreSQL and security settings load cleanly and mask secrets."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv("DATABASE_URL", TEST_DB_URL)
    monkeypatch.setenv("API_KEY_PEPPER", TEST_PEPPER)
    get_settings.cache_clear()

    settings = Settings(_env_file=None)

    assert settings.app_env == "development"
    assert settings.log_level == "DEBUG"
    assert settings.database_url.get_secret_value().startswith("postgresql+psycopg://")
    assert settings.action_payload_max_bytes == 65_536
    assert settings.action_context_max_bytes == 16_384
    # SecretStr should never expose raw credentials or peppers in repr/str.
    assert "secret" not in repr(settings.database_url)
    assert TEST_PEPPER not in repr(settings.api_key_pepper)


def test_settings_rejects_non_postgresql_database_url() -> None:
    """Non-PostgreSQL database URLs fail fast during settings validation."""
    with pytest.raises(ValidationError, match="PostgreSQL scheme"):
        Settings(_env_file=None, database_url="sqlite:///./local.db", api_key_pepper=TEST_PEPPER)


def test_settings_rejects_invalid_app_env() -> None:
    """Unsupported APP_ENV values raise a validation error."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="invalid_env",
            database_url=TEST_DB_URL,
            api_key_pepper=TEST_PEPPER,
        )


def test_settings_requires_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """DATABASE_URL has no hardcoded default credentials and must be provided."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_key_pepper=TEST_PEPPER)


def test_settings_requires_strong_api_key_pepper(monkeypatch: pytest.MonkeyPatch) -> None:
    """API_KEY_PEPPER must be provided and at least 32 characters long."""
    monkeypatch.delenv("API_KEY_PEPPER", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_url=TEST_DB_URL)

    with pytest.raises(ValidationError, match="at least 32 characters"):
        Settings(_env_file=None, database_url=TEST_DB_URL, api_key_pepper="too-short")


def test_settings_validates_payload_size_bounds() -> None:
    """Payload and context size limits reject unsafe or zero bounds."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url=TEST_DB_URL,
            api_key_pepper=TEST_PEPPER,
            action_payload_max_bytes=100,
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url=TEST_DB_URL,
            api_key_pepper=TEST_PEPPER,
            action_context_max_bytes=100,
        )
