"""Environment-backed application settings using Pydantic Settings."""

from decimal import Decimal
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.url_security import validate_outbound_url

AppEnv = Literal["development", "test", "staging", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
ReviewerAuthMode = Literal["legacy_shared_key", "hybrid", "oidc"]
_ALLOWED_OIDC_ALGS = frozenset({"RS256", "ES256"})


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
    database_pool_recycle_seconds: int = Field(default=1800, ge=60, le=86_400)
    database_pool_pre_ping: bool = True
    database_connect_timeout_seconds: int = Field(default=5, ge=1, le=30)
    database_statement_timeout_ms: int = Field(default=15_000, ge=1_000, le=300_000)
    database_lock_timeout_ms: int = Field(default=5_000, ge=500, le=60_000)
    database_idle_in_transaction_timeout_ms: int = Field(default=30_000, ge=5_000, le=300_000)
    database_echo: bool = False

    # Redis (distributed rate limiting; supports redis:// and TLS rediss://)
    redis_url: SecretStr = SecretStr("redis://localhost:6379/0")
    redis_password: SecretStr | None = None
    redis_max_connections: int = Field(default=20, ge=1, le=200)
    redis_connect_timeout_seconds: float = Field(default=2.0, ge=0.1, le=30.0)
    redis_socket_timeout_seconds: float = Field(default=2.0, ge=0.1, le=30.0)

    # Distributed Rate Limiting (Week 7 Step 7E — fixed-window Lua script)
    rate_limit_enabled: bool = True
    rate_limit_key_secret: SecretStr | None = None
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    rate_limit_agent_submit_limit: int = Field(default=60, ge=1, le=100_000)
    rate_limit_sensitive_submit_limit: int = Field(default=20, ge=1, le=100_000)
    rate_limit_agent_read_limit: int = Field(default=120, ge=1, le=100_000)
    rate_limit_execution_limit: int = Field(default=20, ge=1, le=100_000)
    rate_limit_reviewer_approval_limit: int = Field(default=60, ge=1, le=100_000)
    rate_limit_reviewer_recovery_limit: int = Field(default=60, ge=1, le=100_000)
    rate_limit_dashboard_read_limit: int = Field(default=120, ge=1, le=100_000)
    rate_limit_dashboard_audit_limit: int = Field(default=60, ge=1, le=100_000)
    rate_limit_auth_failure_limit: int = Field(default=20, ge=1, le=10_000)
    rate_limit_auth_failure_window_seconds: int = Field(default=300, ge=1, le=86_400)
    rate_limit_default_submit_fail_mode: Literal["open", "closed"] = "open"
    rate_limit_auth_failure_agent_fail_mode: Literal["open", "closed"] | None = None

    # Gateway security & payload bounds (required pepper; no secret hardcoded in source)
    api_key_pepper: SecretStr
    max_request_body_bytes: int = Field(default=1_048_576, ge=1_024, le=10_485_760)
    action_payload_max_bytes: int = Field(default=65_536, ge=1_024, le=1_048_576)
    action_context_max_bytes: int = Field(default=16_384, ge=512, le=262_144)

    # Human Reviewer Authentication (phased migration: legacy_shared_key -> hybrid -> oidc)
    reviewer_auth_mode: ReviewerAuthMode = "legacy_shared_key"
    reviewer_api_key: SecretStr | None = None

    # OIDC / JWT validation settings (required when reviewer_auth_mode == "oidc")
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None
    oidc_roles_claim: str = "roles"
    oidc_allowed_algorithms: tuple[str, ...] = ("RS256", "ES256")
    oidc_clock_skew_seconds: int = Field(default=60, ge=0, le=300)
    oidc_jwks_cache_ttl_seconds: int = Field(default=300, ge=10, le=3600)
    oidc_jwks_min_refresh_interval_seconds: int = Field(default=30, ge=5, le=600)
    oidc_jwks_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)

    # Execution Controller bounds (seconds; adapter calls run outside DB transactions)
    execution_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    execution_isolation_enabled: bool = True
    execution_grace_terminate_seconds: float = Field(default=2.0, ge=0.1, le=30.0)
    execution_ipc_max_request_bytes: int = Field(default=131_072, ge=1_024, le=1_048_576)
    execution_ipc_max_response_bytes: int = Field(default=131_072, ge=1_024, le=1_048_576)
    execution_adapter_timeout_overrides: dict[str, float] = Field(default_factory=dict)
    stale_attempt_grace_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)

    # Stripe Test Mode Refund Adapter (Step 7D — strictly test-mode only; disabled by default)
    stripe_refund_adapter_enabled: bool = False
    stripe_test_api_key: SecretStr | None = None
    stripe_api_base_url: str = "https://api.stripe.com"
    stripe_connect_timeout_seconds: float = Field(default=3.0, ge=0.1, le=30.0)
    stripe_read_timeout_seconds: float = Field(default=8.0, ge=0.1, le=60.0)
    stripe_request_timeout_seconds: float = Field(default=10.0, ge=0.1, le=120.0)
    stripe_max_refund_amount_minor: int = Field(default=1_000_000, ge=1, le=99_999_999)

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

    # Durable Background Worker & Scheduler (Week 7 Step 7F — PostgreSQL-backed)
    worker_enabled: bool = True
    worker_poll_interval_seconds: float = Field(default=2.0, ge=0.1, le=60.0)
    worker_batch_size: int = Field(default=10, ge=1, le=200)
    worker_max_concurrency: int = Field(default=4, ge=1, le=32)
    worker_lease_duration_seconds: float = Field(default=60.0, ge=5.0, le=3600.0)
    worker_lease_renewal_interval_seconds: float = Field(default=20.0, ge=1.0, le=1800.0)
    worker_max_job_lifetime_seconds: float = Field(default=600.0, ge=10.0, le=86_400.0)
    worker_max_job_attempts: int = Field(default=3, ge=1, le=20)
    worker_backoff_base_seconds: float = Field(default=5.0, ge=0.1, le=300.0)
    worker_backoff_max_seconds: float = Field(default=300.0, ge=1.0, le=86_400.0)
    worker_stale_scan_interval_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    worker_approval_expire_interval_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    worker_unknown_reconcile_interval_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    worker_wait_recovery_interval_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    worker_maintenance_interval_seconds: float = Field(default=30.0, ge=1.0, le=3600.0)
    worker_metrics_enabled: bool = False
    worker_metrics_host: str = "127.0.0.1"
    worker_metrics_port: int = Field(default=9101, ge=1024, le=65535)

    # Observability, Telemetry, Metrics, CORS & Trusted Proxy (Week 7 Step 7G)
    otel_enabled: bool = False
    otel_service_name: str = "agentguard"
    otel_exporter_otlp_endpoint: str | None = None
    # Explicit opt-in allowing plaintext HTTP OTLP export in staging/production strictly for
    # trusted internal Docker / in-cluster telemetry collectors. NEVER affects OIDC or Stripe.
    otel_allow_insecure_http: bool = False
    otel_exporter_timeout_seconds: float = Field(default=10.0, ge=0.5, le=60.0)
    otel_sample_ratio: float = Field(default=0.1, ge=0.0, le=1.0)
    otel_console_exporter: bool = False
    metrics_enabled: bool = False
    metrics_auth_token: SecretStr | None = None
    cors_allowed_origins: list[str] = Field(default_factory=list)
    cors_allow_credentials: bool = False
    trusted_proxy_cidrs: list[str] = Field(default_factory=list)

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
    def validate_database_settings(self) -> "Settings":
        """Ensure lock waits fail before the enclosing statement timeout fires."""
        if self.database_lock_timeout_ms >= self.database_statement_timeout_ms:
            raise ValueError(
                "DATABASE_LOCK_TIMEOUT_MS must be strictly less than DATABASE_STATEMENT_TIMEOUT_MS."
            )
        return self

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

    @model_validator(mode="after")
    def validate_oidc_settings(self) -> "Settings":
        """Validate reviewer auth mode, OIDC URLs, and strict asymmetric algorithm allowlist."""
        if not self.oidc_allowed_algorithms or any(
            alg not in _ALLOWED_OIDC_ALGS for alg in self.oidc_allowed_algorithms
        ):
            raise ValueError("oidc_allowed_algorithms must be a non-empty subset of RS256, ES256.")

        if not self.oidc_roles_claim or not self.oidc_roles_claim.strip():
            raise ValueError("oidc_roles_claim must not be blank.")

        allow_http = self.app_env in ("development", "test")
        url_fields = {
            "oidc_issuer": self.oidc_issuer,
            "oidc_jwks_url": self.oidc_jwks_url,
        }
        for name, raw in url_fields.items():
            if raw is None:
                continue
            validate_outbound_url(
                raw,
                name=name,
                allow_http=allow_http,
                allow_query=False,
            )

        any_oidc_set = any(
            val is not None and val.strip()
            for val in (self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)
        )
        all_oidc_set = all(
            val is not None and val.strip()
            for val in (self.oidc_issuer, self.oidc_audience, self.oidc_jwks_url)
        )
        if self.app_env == "production" and self.reviewer_auth_mode != "oidc":
            raise ValueError("REVIEWER_AUTH_MODE must be 'oidc' when APP_ENV=production.")
        if self.reviewer_auth_mode == "oidc" and not all_oidc_set:
            raise ValueError(
                "oidc_issuer, oidc_audience, and oidc_jwks_url are required when "
                "REVIEWER_AUTH_MODE=oidc."
            )
        if self.reviewer_auth_mode == "hybrid" and any_oidc_set and not all_oidc_set:
            raise ValueError(
                "When configuring OIDC in hybrid mode, oidc_issuer, oidc_audience, "
                "and oidc_jwks_url must all be set together."
            )
        return self

    @model_validator(mode="after")
    def validate_stripe_test_settings(self) -> "Settings":
        """Enforce Test Mode credentials and fail-closed config for StripeRefundTestAdapter."""
        if self.stripe_test_api_key is not None:
            raw = self.stripe_test_api_key.get_secret_value().strip()
            if raw.startswith(("sk_live_", "rk_live_")):
                raise ValueError(
                    "Live-mode Stripe credentials are strictly prohibited in AgentGuard MVP."
                )
            if not raw.startswith(("sk_test_", "rk_test_")):
                raise ValueError("STRIPE_TEST_API_KEY must start with sk_test_ or rk_test_.")
        if self.stripe_refund_adapter_enabled:
            if self.app_env == "production":
                raise ValueError(
                    "STRIPE_REFUND_ADAPTER_ENABLED=true is prohibited in production; "
                    "StripeRefundTestAdapter is Test Mode only and no live production "
                    "refund adapter is registered."
                )
            if self.stripe_test_api_key is None:
                raise ValueError(
                    "STRIPE_TEST_API_KEY is required when STRIPE_REFUND_ADAPTER_ENABLED=true."
                )
            validate_outbound_url(
                self.stripe_api_base_url,
                name="STRIPE_API_BASE_URL",
                allow_http=self.app_env in ("development", "test"),
                allow_query=False,
            )
        return self

    @model_validator(mode="after")
    def validate_execution_ipc_settings(self) -> "Settings":
        """Ensure IPC request buffer fits accepted payload + context + envelope overhead."""
        min_request_bytes = self.action_payload_max_bytes + self.action_context_max_bytes + 4096
        if self.execution_ipc_max_request_bytes < min_request_bytes:
            raise ValueError(
                "EXECUTION_IPC_MAX_REQUEST_BYTES must be at least "
                "ACTION_PAYLOAD_MAX_BYTES + ACTION_CONTEXT_MAX_BYTES + 4096 "
                f"({min_request_bytes})."
            )
        return self

    @model_validator(mode="after")
    def validate_worker_settings(self) -> "Settings":
        """Ensure worker lease renewal < lease duration, bounded lifetime, and backoff ordering."""
        if self.worker_lease_renewal_interval_seconds >= self.worker_lease_duration_seconds:
            raise ValueError(
                "WORKER_LEASE_RENEWAL_INTERVAL_SECONDS must be strictly less than "
                "WORKER_LEASE_DURATION_SECONDS."
            )
        if self.worker_max_job_lifetime_seconds <= self.worker_lease_renewal_interval_seconds:
            raise ValueError(
                "WORKER_MAX_JOB_LIFETIME_SECONDS must be strictly greater than "
                "WORKER_LEASE_RENEWAL_INTERVAL_SECONDS."
            )
        if self.worker_backoff_max_seconds < self.worker_backoff_base_seconds:
            raise ValueError("WORKER_BACKOFF_MAX_SECONDS must be >= WORKER_BACKOFF_BASE_SECONDS.")
        return self

    @model_validator(mode="after")
    def validate_production_edge_settings(self) -> "Settings":
        """Enforce safe CORS, rate limiting, metrics auth, and OTel/proxy configuration."""
        if self.app_env == "production":
            if not self.rate_limit_enabled:
                raise ValueError("RATE_LIMIT_ENABLED must be true in production.")
            if self.rate_limit_auth_failure_agent_fail_mode == "open":
                raise ValueError(
                    "RATE_LIMIT_AUTH_FAILURE_AGENT_FAIL_MODE cannot be 'open' in production."
                )
        if self.cors_allow_credentials and "*" in self.cors_allowed_origins:
            raise ValueError(
                "CORS wildcard '*' cannot be combined with CORS_ALLOW_CREDENTIALS=true."
            )
        if self.metrics_auth_token is not None:
            raw = self.metrics_auth_token.get_secret_value()
            if not raw.strip() or len(raw) < 32:
                raise ValueError("METRICS_AUTH_TOKEN must be at least 32 characters long.")
        if (
            (self.metrics_enabled or self.worker_metrics_enabled)
            and self.metrics_auth_token is None
            and self.app_env in ("staging", "production")
        ):
            raise ValueError(
                "METRICS_AUTH_TOKEN is required when API or worker metrics are enabled "
                f"in {self.app_env}."
            )
        if self.otel_console_exporter and self.app_env == "production":
            raise ValueError("OTEL_CONSOLE_EXPORTER must be disabled in production.")
        if self.otel_exporter_otlp_endpoint is not None:
            allow_otlp_http = (
                self.app_env in ("development", "test") or self.otel_allow_insecure_http
            )
            validate_outbound_url(
                self.otel_exporter_otlp_endpoint,
                name="OTEL_EXPORTER_OTLP_ENDPOINT",
                allow_http=allow_otlp_http,
                allow_query=False,
            )
        if self.trusted_proxy_cidrs:
            import ipaddress

            for cidr in self.trusted_proxy_cidrs:
                network = ipaddress.ip_network(cidr, strict=False)
                if network.prefixlen == 0:
                    raise ValueError(
                        "TRUSTED_PROXY_CIDRS must not include wildcard networks "
                        "(0.0.0.0/0 or ::/0)."
                    )
        return self

    def resolve_execution_timeout(self, adapter_name: str) -> float:
        """Return trusted execution deadline for ``adapter_name`` (never from caller payload)."""
        override = self.execution_adapter_timeout_overrides.get(adapter_name)
        if override is not None:
            return float(override)
        return float(self.execution_timeout_seconds)

    @field_validator("execution_adapter_timeout_overrides", mode="before")
    @classmethod
    def validate_adapter_timeout_overrides(cls, value: object) -> dict[str, float]:
        """Ensure per-adapter timeout overrides are safe, finite, non-boolean, and bounded."""
        if not isinstance(value, dict):
            raise ValueError("execution_adapter_timeout_overrides must be a mapping.")
        validated: dict[str, float] = {}
        for name, timeout in value.items():
            if not isinstance(name, str) or not name.strip() or len(name) > 64:
                raise ValueError("Adapter timeout override key must be 1..64 non-blank chars.")
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise ValueError(f"Timeout override for '{name}' must be a numeric value.")
            numeric = float(timeout)
            if not (0.05 <= numeric <= 120.0):
                raise ValueError(
                    f"Timeout override for '{name}' must be between 0.05 and 120.0 seconds."
                )
            validated[name] = numeric
        return validated

    @field_validator("otel_exporter_otlp_endpoint", mode="before")
    @classmethod
    def normalize_empty_otlp_endpoint(cls, value: object) -> object:
        """Coerce empty or whitespace-only optional OTLP endpoint strings to None."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("redis_url")
    @classmethod
    def validate_redis_url(cls, value: SecretStr) -> SecretStr:
        """Allow only redis:// or TLS rediss:// connection schemes."""
        cleaned = value.get_secret_value().strip()
        if not cleaned.startswith(("redis://", "rediss://")):
            raise ValueError("REDIS_URL must start with 'redis://' or 'rediss://'.")
        return SecretStr(cleaned)

    @field_validator("rate_limit_key_secret")
    @classmethod
    def validate_rate_limit_key_secret(cls, value: SecretStr | None) -> SecretStr | None:
        """Require strong secret (>= 32 chars) when RATE_LIMIT_KEY_SECRET is set."""
        if value is None:
            return None
        raw = value.get_secret_value()
        if not raw.strip() or len(raw) < 32:
            raise ValueError("RATE_LIMIT_KEY_SECRET must be at least 32 characters long.")
        return value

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
