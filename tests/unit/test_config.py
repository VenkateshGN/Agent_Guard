"""Unit tests for Pydantic Settings configuration loading and validation."""

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings


def test_settings_loads_valid_postgresql_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid PostgreSQL settings load cleanly and normalize log level casing."""
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("LOG_LEVEL", "debug")
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://agentguard:secret@localhost:5432/agentguard",
    )
    get_settings.cache_clear()

    settings = Settings(_env_file=None)

    assert settings.app_env == "development"
    assert settings.log_level == "DEBUG"
    assert settings.database_url.get_secret_value().startswith("postgresql+psycopg://")
    # SecretStr should never expose raw credentials in repr/str.
    assert "secret" not in repr(settings.database_url)


def test_settings_rejects_non_postgresql_database_url() -> None:
    """Non-PostgreSQL database URLs fail fast during settings validation."""
    with pytest.raises(ValidationError, match="PostgreSQL scheme"):
        Settings(_env_file=None, database_url="sqlite:///./local.db")


def test_settings_rejects_invalid_app_env() -> None:
    """Unsupported APP_ENV values raise a validation error."""
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="invalid_env",
            database_url="postgresql+psycopg://user:pass@localhost:5432/db",
        )


def test_settings_requires_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """DATABASE_URL has no hardcoded default credentials and must be provided."""
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
