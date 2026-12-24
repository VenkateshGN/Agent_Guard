"""Environment-backed application settings using Pydantic Settings."""

from decimal import Decimal
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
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

    # Human Approval Reviewer Authentication (optional MVP shared key; fail-closed when unset)
    reviewer_api_key: SecretStr | None = None

    # Execution Controller bounds (seconds; adapter calls run outside DB transactions)
    execution_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    stale_attempt_grace_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)

    # Reconciliation bounds & lease settings
    reconciliation_timeout_seconds: float = Field(default=10.0, ge=0.1, le=120.0)
    stale_reconciliation_grace_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    reconciliation_backoff_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    reconciliation_max_attempts: int = Field(default=3, ge=1, le=20)

    # Outcome Verification bounds, lease, and backoff settings
    verification_timeout_seconds: float = Field(default=10.0, ge=0.1, le=120.0)
    verification_lease_grace_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    verification_backoff_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    verification_max_attempts: int = Field(default=3, ge=1, le=20)

    # Recovery retry bounds (maximum TOTAL provider attempts per logical Execution,
    # including the original attempt #1).
    recovery_max_retry_attempts: int = Field(default=3, ge=1, le=20)
    recovery_retry_backoff_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)

    # Risk assessment thresholds (0 < medium < high < critical <= 100)
    risk_medium_threshold: int = Field(default=25, ge=1, le=98)
    risk_high_threshold: int = Field(default=50, ge=2, le=99)
    risk_critical_threshold: int = Field(default=80, ge=3, le=100)

    # Risk factor maximum weights (must be non-negative and sum to exactly 100)
    risk_weight_sensitivity: int = Field(default=25, ge=0, le=100)
    risk_weight_financial: int = Field(default=30, ge=0, le=100)
    risk_weight_reversibility: int = Field(default=15, ge=0, le=100)
    risk_weight_target_criticality: int = Field(default=10, ge=0, le=100)
    risk_weight_policy_posture: int = Field(default=10, ge=0, le=100)
    risk_weight_context_completeness: int = Field(default=10, ge=0, le=100)

    # Financial impact bands for explicit base currency (no external currency conversion)
    risk_financial_base_currency: str = Field(default="USD", pattern=r"^[A-Z]{3}$")
    risk_financial_band_low_max: Decimal = Field(default=Decimal("100"), ge=0)
    risk_financial_band_medium_max: Decimal = Field(default=Decimal("500"), ge=0)
    risk_financial_band_high_max: Decimal = Field(default=Decimal("2500"), ge=0)

    @property
    def default_max_auto_approve_risk(self) -> int:
        """Return the highest risk score eligible for auto-approval (below HIGH threshold)."""
        return self.risk_high_threshold - 1

    @model_validator(mode="after")
    def validate_risk_settings(self) -> "Settings":
        """Validate ordering of risk thresholds, weight total == 100, and financial bands."""
        if not (
            0
            < self.risk_medium_threshold
            < self.risk_high_threshold
            < self.risk_critical_threshold
            <= 100
        ):
            raise ValueError("Risk thresholds must satisfy 0 < medium < high < critical <= 100.")
        weight_sum = (
            self.risk_weight_sensitivity
            + self.risk_weight_financial
            + self.risk_weight_reversibility
            + self.risk_weight_target_criticality
            + self.risk_weight_policy_posture
            + self.risk_weight_context_completeness
        )
        if weight_sum != 100:
            raise ValueError(f"Risk factor weights must sum to 100 (got {weight_sum}).")
        for label, band in (
            ("risk_financial_band_low_max", self.risk_financial_band_low_max),
            ("risk_financial_band_medium_max", self.risk_financial_band_medium_max),
            ("risk_financial_band_high_max", self.risk_financial_band_high_max),
        ):
            if not band.is_finite():
                raise ValueError(f"{label} must be finite.")
        if not (
            self.risk_financial_band_low_max
            < self.risk_financial_band_medium_max
            < self.risk_financial_band_high_max
        ):
            raise ValueError("Financial risk bands must satisfy low_max < medium_max < high_max.")
        return self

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

    @field_validator("reviewer_api_key")
    @classmethod
    def validate_reviewer_api_key(cls, value: SecretStr | None) -> SecretStr | None:
        """Validate optional REVIEWER_API_KEY (>= 32 chars, non-blank) when configured."""
        if value is None:
            return None
        raw = value.get_secret_value()
        if not raw.strip() or len(raw) < 32:
            raise ValueError("REVIEWER_API_KEY must be non-blank and at least 32 characters long.")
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
