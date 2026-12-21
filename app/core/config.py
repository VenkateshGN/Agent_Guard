"""Environment-backed application settings using Pydantic Settings."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnv = Literal["development", "test", "staging", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    """Typed runtime configuration loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "AgentGuard"
    app_version: str = "0.1.0"
    app_env: AppEnv = "development"
    debug: bool = False
    log_level: LogLevel = "INFO"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    # Database (required; no credentials hardcoded in source)
    database_url: SecretStr
    database_pool_size: int = Field(default=5, ge=1, le=100)
    database_max_overflow: int = Field(default=10, ge=0, le=100)
    database_pool_timeout: int = Field(default=30, ge=1, le=120)
    database_pool_pre_ping: bool = True
    database_echo: bool = False

    # Redis (provisioned for later caching, rate limiting, and coordination)
    redis_url: str = "redis://localhost:6379/0"

    # Gateway security & payload bounds (required pepper; no secret hardcoded in source)
    api_key_pepper: SecretStr
    action_payload_max_bytes: int = Field(default=65_536, ge=1_024, le=1_048_576)
    action_context_max_bytes: int = Field(default=16_384, ge=512, le=262_144)

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr) -> SecretStr:
        """Ensure the configured database URL targets PostgreSQL with psycopg."""
        raw = value.get_secret_value().strip()
        if not raw:
            raise ValueError("DATABASE_URL must not be empty.")
        if not raw.startswith(("postgresql+psycopg://", "postgresql://")):
            raise ValueError(
                "DATABASE_URL must use a PostgreSQL scheme "
                "('postgresql+psycopg://' or 'postgresql://')."
            )
        return value

    @field_validator("api_key_pepper")
    @classmethod
    def validate_api_key_pepper(cls, value: SecretStr) -> SecretStr:
        """Require a strong server-side pepper (>= 32 chars) for HMAC API key hashing."""
        raw = value.get_secret_value()
        if not raw.strip() or len(raw) < 32:
            raise ValueError("API_KEY_PEPPER must be at least 32 characters long.")
        return value

    @field_validator("log_level", mode="before")
    @classmethod
    def normalize_log_level(cls, value: str) -> str:
        """Allow lowercase or mixed-case log level environment values."""
        if isinstance(value, str):
            return value.upper()
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance.

    Call `get_settings.cache_clear()` in tests after mutating environment variables.
    """
    return Settings()
