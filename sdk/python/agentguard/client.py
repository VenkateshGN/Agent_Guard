"""Synchronous HTTP client for integrating external AI agents with AgentGuard."""

from __future__ import annotations

from typing import Any

import httpx

from agentguard.config import DEFAULT_TIMEOUT_SECONDS, AgentGuardConfig
from agentguard.exceptions import (
    AgentGuardConnectionError,
    AgentGuardSDKError,
    AgentGuardTimeoutError,
    error_from_response,
)
from agentguard.resources.actions import ActionsResource
from agentguard.resources.agents import AgentsResource
from agentguard.resources.executions import ExecutionsResource
from agentguard.resources.recovery import RecoveryResource


class AgentGuardClient:
    """Thin, typed client for AgentGuard's agent-facing ``/api/v1`` REST endpoints.

    Reliability & security invariants:
    - Never duplicates backend safety, policy, risk, approval, execution, or recovery logic.
    - Never blindly retries POST requests on network/timeout errors (outcome is UNKNOWN).
    - Uses bounded request timeouts and never exposes ``api_key`` in repr, logs, or exceptions.
    """

    def __init__(
        self,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        config: AgentGuardConfig | None = None,
        http_client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if config is not None:
            self._config = config
        else:
            if base_url is None or api_key is None:
                raise ValueError("Provide either config= or both base_url= and api_key=.")
            self._config = AgentGuardConfig(base_url=base_url, api_key=api_key, timeout=timeout)

        if http_client is not None:
            self._http = http_client
            self._owns_client = False
        else:
            self._http = httpx.Client(
                base_url=self._config.base_url,
                timeout=httpx.Timeout(self._config.timeout),
                transport=transport,
                headers={"Accept": "application/json"},
            )
            self._owns_client = True

        self._closed = False
        self.agents = AgentsResource(self)
        self.actions = ActionsResource(self)
        self.executions = ExecutionsResource(self)
        self.recovery = RecoveryResource(self)

    @classmethod
    def from_env(
        cls,
        *,
        base_url_env: str = "AGENTGUARD_BASE_URL",
        api_key_env: str = "AGENTGUARD_API_KEY",
        timeout_env: str = "AGENTGUARD_TIMEOUT_SECONDS",
        transport: httpx.BaseTransport | None = None,
    ) -> AgentGuardClient:
        """Create an ``AgentGuardClient`` configured from environment variables."""
        config = AgentGuardConfig.from_env(
            base_url_env=base_url_env,
            api_key_env=api_key_env,
            timeout_env=timeout_env,
        )
        return cls(config=config, transport=transport)

    @property
    def base_url(self) -> str:
        return self._config.base_url

    @property
    def timeout(self) -> float:
        return self._config.timeout

    @property
    def is_closed(self) -> bool:
        return self._closed

    def __repr__(self) -> str:
        return (
            f"AgentGuardClient(base_url={self._config.base_url!r}, "
            f"api_key='[REDACTED]', timeout={self._config.timeout!r})"
        )

    def __enter__(self) -> AgentGuardClient:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP client if owned by this SDK instance."""
        if not self._closed:
            self._closed = True
            if self._owns_client:
                self._http.close()

    def _build_headers(self, extra_headers: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self._config.api_key}"}
        if extra_headers:
            for key, value in extra_headers.items():
                if key.lower() != "authorization":
                    headers[key] = value
        return headers

    def request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        """Execute one bounded HTTP request without blind retries (never leaks API keys)."""
        if self._closed:
            raise AgentGuardSDKError(
                "AgentGuardClient is already closed.",
                code="CLIENT_CLOSED",
                secret=self._config.api_key,
            )

        req_headers = self._build_headers(headers)
        try:
            response = self._http.request(
                method=method,
                url=path,
                params=params,
                json=json_body,
                headers=req_headers,
            )
        except httpx.TimeoutException as exc:
            raise AgentGuardTimeoutError(
                f"Request to AgentGuard timed out after {self._config.timeout}s. "
                "The outcome may be UNKNOWN; do not blindly retry with a new Idempotency-Key.",
                code="REQUEST_TIMEOUT",
                secret=self._config.api_key,
            ) from exc
        except httpx.RequestError as exc:
            raise AgentGuardConnectionError(
                "Unable to communicate with AgentGuard. "
                "If this was a mutating request, outcome is UNKNOWN until checked.",
                code="CONNECTION_ERROR",
                secret=self._config.api_key,
            ) from exc

        parsed: Any = None
        try:
            if response.content:
                parsed = response.json()
        except ValueError:
            parsed = None

        if response.status_code >= 400:
            raise error_from_response(
                status_code=response.status_code,
                body=parsed,
                header_correlation_id=response.headers.get("X-Correlation-ID"),
                secret=self._config.api_key,
            )

        if parsed is None:
            raise AgentGuardSDKError(
                "AgentGuard returned an empty or non-JSON response.",
                code="INVALID_RESPONSE",
                status_code=response.status_code,
                correlation_id=response.headers.get("X-Correlation-ID"),
                secret=self._config.api_key,
            )
        return parsed
