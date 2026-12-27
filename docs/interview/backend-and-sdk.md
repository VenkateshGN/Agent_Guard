# AgentGuard — Backend, FastAPI, SDK & LangGraph Interview Guide

Source-verified backend engineering interview reference for **AgentGuard** (`week9-security-hardening`, commit `2a53953`). Every file path, class, method, and endpoint below reflects the actual repository implementation—no invented APIs or unimplemented architecture.

---

## 1. FastAPI Architecture

- **Entry point & application factory:** `app/main.py` exposes `create_app()` and instantiates `app = create_app()`. Using a factory lets tests call `create_app()` cleanly after clearing cached settings (`get_settings.cache_clear()`).
- **Lifespan management:** `lifespan()` configures structured logging (`configure_logging()`), OpenTelemetry (`configure_telemetry()`), and SQLAlchemy tracing (`instrument_sqlalchemy_engine(get_engine())`); enforces fail-closed production startup guards (`REVIEWER_AUTH_MODE == "oidc"`, `RATE_LIMIT_ENABLED == True`); and shuts down telemetry, Redis pool (`reset_redis_client()`), and SQLAlchemy engine (`dispose_engine()`) cleanly.
- **Routers & endpoint organization:** Seven `APIRouter` modules mounted in `create_app()`:
  - `app/modules/gateway/router.py` (`/api/v1`: `/agents/me`, `/actions`)
  - `app/modules/evaluation/router.py` (`/api/v1`: `/actions/{id}/evaluate`, `/evaluation`, `/risk-assessments`)
  - `app/modules/approvals/router.py` (`/api/v1/approvals`)
  - `app/modules/execution/router.py` (`/api/v1`: execute, get execution/attempts, `/verify`, `/reconcile`, `/sweep-stale`, `/reconcile-unknown`)
  - `app/modules/diagnosis/router.py` (`/api/v1`: `/executions/{id}/diagnosis`)
  - `app/modules/recovery/router.py` (`/api/v1`: `/recovery-decisions`)
  - `app/modules/dashboard/router.py` (`/api/v1/dashboard`: 12 read-only observability endpoints)
  - Plus FastAPI root probes `/health` (liveness), `/ready` (PostgreSQL gate + advisory Redis status), and Bearer-protected `/metrics` (`METRICS_ENABLED`, `METRICS_AUTH_TOKEN`). The standalone worker exposes its own separate Bearer-protected `:9101/metrics` listener (`app/workers/metrics_server.py`, controlled by `WORKER_METRICS_*` and `METRICS_AUTH_TOKEN`).
- **Dependency injection (`Depends`):** Routers inject `get_db()` (`app/db/session.py`), `get_authenticated_agent()` (`app/modules/gateway/dependencies.py`), `resolve_correlation_id()`, reviewer auth/RBAC dependencies (`app/modules/approvals/dependencies.py`), and `enforce_rate_limit()` (`app/core/rate_limit/dependencies.py`). Tests override dependencies without patching global state.
- **Middleware stack (outermost → innermost):**
  1. `SecurityHeadersMiddleware` (`app/core/http_middleware.py`) — pure ASGI, wraps every response including `400`/`413`/`5xx` (`nosniff`, `DENY`, `Referrer-Policy`, `no-store` on `/api*`, HSTS in `production`; `Content-Security-Policy` is configured at the Nginx edge in `deploy/nginx/agentguard.conf`).
  2. `RequestBodySizeLimitMiddleware` (`app/core/http_middleware.py`) — pure ASGI, enforces `max_request_body_bytes` (default `1,048,576` B) before JSON buffering/parsing (`413`).
  3. `CORSMiddleware` (mounted only when `cors_allowed_origins` is non-empty).
  4. `correlation_id_middleware` (`app/main.py`) — generates `corr_<uuid>`, extracts W3C `traceparent`/`tracestate`, starts HTTP OTel span, records Prometheus request metrics, and sets `X-Correlation-ID`.
- **Configuration management:** `Settings(BaseSettings)` in `app/core/config.py` (cached via `@lru_cache(maxsize=1)` `get_settings()`). Sensitive values (`database_url`, `redis_url`, `redis_password`, `api_key_pepper`, `reviewer_api_key`, `metrics_auth_token`, `rate_limit_key_secret`, `stripe_test_api_key`) use `SecretStr`. Cross-field `@model_validator`s enforce risk-weight sums (`== 100`), OIDC/Stripe/OTLP URL rules (`app/core/url_security.py`), IPC buffer sizing, worker lease bounds, and production fail-closed checks.

---

## 2. Pydantic & Validation

- **Request schemas:** Strict Pydantic v2 models (e.g., `ActionSubmitRequest` in `app/modules/gateway/schemas.py` with `action_type`, `name`, `description`, `requested_payload`, `context`; `StripeRefundPayload` in `app/modules/execution/adapters/stripe_refund.py` with `extra="forbid", frozen=True`).
- **Response schemas:** Explicit allowlist DTOs (`ActionResponse`, `ActionDetailResponse`, `ExecutionResponse`, `ExecutionAttemptResponse`, `Dashboard*`) prevent accidental exposure of `requested_payload`, `context`, `policy_snapshot`, `idempotency_key`, or credential fields.
- **Field validation:** Custom validators reject `bool`/`float` amounts for Stripe refunds (`reject_bool_or_float_amount`), normalize 3-letter ISO currencies (`normalize_currency`), validate `pi_...`/`ch_...` XOR targets (`require_exactly_one_target`), enforce `MAX_JSON_DEPTH = 32`, validate `Idempotency-Key` (`validate_idempotency_key()`), and validate `offset <= MAX_PAGE_OFFSET` (`10,000`).
- **Enum usage:** `StrEnum` classes in `app/core/enums.py` (`ActionState`, `ExecutionState`, `ExecutionAttemptStatus`, `RecoveryAction`, `RecoveryDecisionStatus`, `PolicyEffect`, `RiskLevel`, `BackgroundJobType`, `BackgroundJobStatus`, `AuditActorType`) align Python code with PostgreSQL CHECK constraints.
- **Validation errors & HTTP status codes:** `handle_validation_error` in `app/main.py` strips raw `input` values, applies `redact_string()` to `loc` and `msg`, and maps `json_invalid` decode failures to `400 BAD_REQUEST` and schema violations to `422 VALIDATION_ERROR` inside the canonical `AgentGuardError.to_response_payload()` envelope.

---

## 3. SQLAlchemy & Service Architecture

- **ORM models (`app/db/models/__init__.py` — 12 tables):** `Agent`, `AgentAPIKey`, `AgentPermission`, `Policy`, `ActionRequest`, `RiskAssessment`, `Approval`, `Execution`, `ExecutionAttempt`, `RecoveryDecision`, `AuditEvent`, `BackgroundJob`.
- **Database sessions:** Synchronous SQLAlchemy 2.0 `create_engine()` + `sessionmaker(autoflush=False, autocommit=False, expire_on_commit=False)` in `app/db/session.py`. `get_db()` yields one session per request and rolls back on unhandled exceptions.
- **Layer separation:**
  - **Routers:** HTTP parsing, rate limiting, auth deps, status codes, headers.
  - **Services:** Business logic, state transitions, locking, transaction boundaries (`GatewayService`, `EvaluationService`, `ApprovalService`, `ExecutionService`, `OutcomeVerificationService`, `ReconciliationService`, `RecoveryDecisionService`).
  - **Repositories:** Encapsulated SQLAlchemy queries (`AuditRepository` is strictly append-only; agent queries always filter by `agent_id` to prevent IDOR).
- **Transaction boundaries & external calls:** `ExecutionService` uses **three phases**—Phase 1 commits `Execution = EXECUTING` + `ExecutionAttempt = STARTED` and releases row locks; Phase 2 executes the external adapter outside any DB transaction inside `SubprocessExecutionRunner`; Phase 3 re-acquires row locks in canonical order (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) and atomically persists the outcome and audit event. Holding DB connections across slow/hung HTTP calls would exhaust `database_pool_size` and block concurrent locks/cancellations.
- **Alembic migrations:** 5 versioned migrations in `alembic/versions/` targeting head `d7f2a9c4b1e8` (applied via `uv run alembic upgrade head`, verified via `uv run alembic current`).

---

## 4. Authentication & Authorization

- **Agent API keys (`app/modules/gateway/dependencies.py`, `app/core/security.py`):** Keys use `ag_{env}_{prefix}.{secret}`. Secrets are stored hashed with `api_key_pepper` using HMAC-SHA256 or HMAC-SHA512. `get_authenticated_agent()` rejects missing/malformed/duplicate `Authorization` headers, checks key prefix candidates with constant-time `hmac.compare_digest()` (plus a dummy verification path when unknown), checks expiry/revocation and `agent.status == ACTIVE`, and returns `401` or `403`.
- **Reviewer authentication (`app/modules/approvals/dependencies.py`):** Supports three modes via `REVIEWER_AUTH_MODE`: `legacy_shared_key` (`X-Reviewer-Key` + `X-Reviewer-ID`, grants `ADMIN`), `hybrid`, and `oidc`. **`APP_ENV=production` rejects non-`oidc` modes at both config validation and lifespan startup.** Dual-auth routes use `extract_dual_auth_bearer_token()` so malformed/duplicate headers still trigger auth-failure rate limiting.
- **OIDC/JWT & JWKS (`app/core/oidc.py`):** `OIDCVerifier.verify_token()` checks length (`<= 8192`), 3 dot-separated segments, `typ` (`None`, `"JWT"`, `"at+jwt"`), `alg` (`RS256`/`ES256` allowlist), `kid`, signature via `JWKSCache` (single-flight lock-free network fetch, cooldown enforced even when empty, `verify=True`, `follow_redirects=False`, 128 KiB streaming cap, RSA `>= 2048` bits, EC `SECP256R1`), `exp`/`nbf`/`iat`/`sub`/`iss`/`aud`, and role claims.
- **RBAC (`app/core/rbac.py`):** Deterministic `ROLE_PERMISSIONS` mapping for `viewer`, `reviewer`, `operator`, and `admin`. Unknown, missing, or empty role claims fail closed. RBAC never overrides policy `DENY`, risk thresholds, or human approvals.
- **Redis rate limiting (`app/core/rate_limit/`):** `DistributedRateLimiter` hashes identities with `hash_identity()` (HMAC/SHA-256 keyed by `derive_rate_limit_key_secret()`), parses `X-Forwarded-For` right-to-left stripping `trusted_proxy_cidrs`, and executes an atomic fixed-window Lua script against Redis 7. Financial/execution/approval/retry/reviewer-auth-failure scopes **fail closed (`503`)** on Redis outage; `AUTH_FAILURE_AGENT` defaults to **fail closed** in `production`; read-only diagnosis/reconciliation/dashboard scopes **fail open**.

---

## 5. AgentGuard Python SDK (`sdk/python/agentguard/`)

- **Package structure:** `client.py` (`AgentGuardClient`), `config.py` (`AgentGuardConfig`, `validate_idempotency_key`), `exceptions.py` (typed hierarchy + `redact_secret`), `models.py` (Pydantic response models), and `resources/{agents,actions,executions,recovery}.py`.
- **Initialization:** `AgentGuardClient(base_url=..., api_key=...)` or `AgentGuardClient.from_env()` (reads `AGENTGUARD_BASE_URL`, `AGENTGUARD_API_KEY`, `AGENTGUARD_TIMEOUT_SECONDS`). `__repr__()` masks `api_key` as `'[REDACTED]'`.
- **HTTPX communication:** Uses synchronous `httpx.Client` with bounded `httpx.Timeout`, `Accept: application/json`, optional injected `transport` for tests, and context-manager cleanup (`close()`).
- **Auth & idempotency headers:** `_build_headers()` injects `Authorization: Bearer <api_key>` (preventing caller `extra_headers` from overriding it). `ActionsResource.submit()` requires an explicit caller-owned `idempotency_key`, sends `Idempotency-Key` and optional `X-Correlation-ID`, and **never** regenerates keys or blindly retries `POST` requests.
- **Error handling (`exceptions.py`):** Maps HTTP errors via `error_from_response()` into `AgentGuardAuthError` (`401`), `AgentGuardAuthorizationError` (`403`), `AgentGuardNotFoundError` (`404`), `AgentGuardValidationError` (`400`/`422`), `AgentGuardConflictError` (`409`), and transport failures into `AgentGuardTimeoutError` / `AgentGuardConnectionError` (`AgentGuardTransportError`). Every exception redacts `api_key` from messages and nested details.

---

## 6. LangGraph Integration (`integrations/langgraph/` & `examples/langgraph_refund_agent/`)

- **ProtectedTool (`integrations/langgraph/protected_tool.py`):** Never accepts or invokes a local Python business callable. Every action goes strictly through `AgentGuardClient.actions.submit()`, `evaluate()`, and `execute()`. Unregistered server-side action types fail closed with `422 UNSUPPORTED_ACTION_TYPE`.
- **External LangGraph refund agent (`examples/langgraph_refund_agent/agent.py`):**
  - Graph nodes: `verify_identity -> prepare_refund -> submit_and_evaluate -> [wait_for_approval | execute_authorized | blocked] -> [handle_unknown_outcome] -> emit_summary`.
  - `RefundAgentRunner` encapsulates the compiled graph behind a validated public entry point; `assert_clean_refund_state()` rejects payment, database, or reviewer credential keys recursively inside LangGraph state (`ProtectedExecutionBypassError`).
  - Resuming after approval reuses the exact same `action_id` and `idempotency_key`. On `UNKNOWN`, `handle_unknown_outcome` inspects diagnosis/recovery status read-only and never retries.
- **Demo boundary:** `examples/langgraph_refund_agent/` and `examples/local_stripe_provider/` are demonstration/integration examples—they hold **no** provider credentials, database URLs, or reviewer keys.

---

## 7. End-to-End Refund Request Walkthrough (Actual Files & Functions)

1. **LangGraph:** `RefundAgentRunner` invokes `RefundTool` (`examples/langgraph_refund_agent/refund_tool.py`), wrapping `ProtectedTool.submit_and_evaluate()`.
2. **SDK:** `ActionsResource.submit()` (`sdk/python/agentguard/resources/actions.py`) calls `AgentGuardClient.request_json("POST", "/api/v1/actions", ...)` with `Authorization: Bearer ag_...` and `Idempotency-Key`.
3. **Middleware:** `SecurityHeadersMiddleware` → `RequestBodySizeLimitMiddleware` (`app/core/http_middleware.py`) → `correlation_id_middleware` (`app/main.py`).
4. **Auth & Rate Limit:** `get_authenticated_agent()` (`app/modules/gateway/dependencies.py`) verifies the HMAC key; `submit_action()` (`app/modules/gateway/router.py`) selects `RateLimitScope.AGENT_SENSITIVE_SUBMIT` via `is_sensitive_action_type("payment.refund")` and calls `enforce_rate_limit()` (fails closed on Redis outage).
5. **Gateway & Persistence:** `GatewayService.submit_action()` (`app/modules/gateway/service.py`) canonicalizes JSONB (`canonical_request_fingerprint()`), checks duplicate/conflict (`action_matches_request()`), persists `ActionRequest(status="RECEIVED")` + `AuditEvent`, and returns `201 Created` (or `200 OK` + `Idempotent-Replay: true`).
6. **Evaluation:** `ActionsResource.evaluate()` → `POST /api/v1/actions/{id}/evaluate` → `EvaluationService.evaluate_action()` runs `SafetyEngine`, `PolicyEvaluator`, and `assess_risk()`. High-value or `REQUIRE_APPROVAL` refunds transition to `AWAITING_APPROVAL` (`Approval = PENDING`).
7. **Execution:** After approval, `ActionsResource.execute()` → `POST /api/v1/actions/{id}/execute` → `ExecutionService.execute_action()` executes Phase 1 (`EXECUTING`/`STARTED`), Phase 2 (`SubprocessExecutionRunner` → `StripeRefundTestAdapter.execute()` in non-prod Test Mode or `MockExecutionAdapter` in dev/test), and Phase 3 (atomic commit + `AuditEvent`).
8. **Response:** Returns `ExecutionResponse` (`id`, `status`, `external_reference`, `result`, `error`, `correlation_id` — omitting `idempotency_key`, raw payload, and credentials). SDK parses into `Execution` model and returns to LangGraph.

---

## 8. 20 Backend & Integration Interview Questions

1. **Why FastAPI?** Native Pydantic v2 validation, clean `Depends` dependency injection, automatic OpenAPI docs (disabled in `production`), high-throughput ASGI middleware support, and clear typed router contracts.
2. **Why Pydantic?** Enforces strict runtime parsing/serialization (e.g., `extra="forbid"`, rejecting `bool` as `int`, normalizing currencies), drives FastAPI error handling, and separates external DTOs from internal ORM models.
3. **What is dependency injection here?** Passing request-scoped collaborators (`Session`, `AuthenticatedAgent`, `correlation_id`, RBAC guards) via `Depends(...)` instead of instantiating them inside route handlers—keeping routes focused and cleanly overridable in tests.
4. **What is middleware?** Wrapping every request/response across all routes. AgentGuard uses pure ASGI middleware (`SecurityHeadersMiddleware`, `RequestBodySizeLimitMiddleware`) so body limits trigger *before* JSON parsing and security headers apply even to `413`/`500` errors.
5. **Why separate routers, services, and repositories?** Routers speak HTTP, services enforce business rules/state transitions/locks, and repositories isolate SQLAlchemy queries (`AuditRepository` is append-only; queries scope by `agent_id`). Each layer is independently testable.
6. **Why SQLAlchemy 2.0?** Explicit `select()` statements with full parameterization (no SQL injection), mature PostgreSQL JSONB / `FOR UPDATE SKIP LOCKED` support, and clean ORM mapping to Alembic migrations.
7. **What is a database session?** A unit-of-work wrapper around a pooled DB connection (`get_db()` yields one session per request). It tracks pending ORM changes and commits/rolls back atomically so partial writes never leak on error.
8. **Why use Alembic?** Version-controlled, repeatable schema migrations (`alembic/versions/`, head `d7f2a9c4b1e8`) ensuring dev, CI, and production share identical constraints, indexes, and enum checks.
9. **Why HTTPX?** Consistent sync/stream API, explicit per-phase timeouts (`connect`/`read`/`write`/`pool`), explicit `verify=True` and `follow_redirects=False`, zero hidden retries, and native `MockTransport` support in tests.
10. **How does API key authentication work?** Keys follow `ag_{env}_{prefix}.{secret}`. The server looks up active prefix candidates, computes peppered HMAC-SHA256/512, compares in constant time with `hmac.compare_digest()` (running a dummy comparison if missing to blunt timing differences), and verifies key expiry/revocation and agent status.
11. **Difference between authentication and authorization?** Authentication verifies *who* is calling (`get_authenticated_agent()`, `OIDCVerifier`). Authorization checks *what* they may do (`agent_id` row scoping, `ROLE_PERMISSIONS` RBAC, `PolicyEvaluator`, `ApprovalService`).
12. **How does JWT validation work?** Rejects oversized/malformed strings, checks `typ` and `alg` allowlist (`RS256`/`ES256`), fetches signing key by `kid` from cached JWKS, and verifies signature plus `exp`, `nbf`, `iat`, `iss`, `aud`, `sub`, and `roles` claims.
13. **What is JWKS?** JSON Web Key Set—a public-key endpoint published by the IdP. `JWKSCache` caches keys in memory with TTL (`300s`), single-flight refresh, cooldown on failed/empty fetches, 128 KiB streaming cap, RSA ≥ 2048, and EC P-256 enforcement.
14. **How does Redis support rate limiting?** One atomic fixed-window Lua script runs on Redis 7 so multiple FastAPI instances share identical counters with zero check-then-increment race conditions. Identity keys are hashed before storage.
15. **How does the SDK communicate with AgentGuard?** `AgentGuardClient` wraps a synchronous `httpx.Client`, attaches `Authorization: Bearer` and `Idempotency-Key`, maps error envelopes to typed exceptions, redacts the API key, and never blindly retries `POST` calls.
16. **How does LangGraph use the SDK?** Through `ProtectedTool`, which calls `submit`, `evaluate`, and `execute` on `AgentGuardClient.actions`—never accepting local business-logic callables or storing provider secrets in graph state.
17. **How are exceptions translated into HTTP responses?** `_register_exception_handlers()` in `app/main.py` catches `RateLimitExceededError`, `AgentGuardError`, `RequestValidationError`, `StarletteHTTPException`, and generic `Exception` (logging only `exc.__class__.__name__` and returning `InternalServerError`), emitting a canonical `{error: {code, message, correlation_id, details}}` JSON envelope.
18. **How do you prevent secrets from appearing in logs?** `SecretStr` settings, `SecretRedactionFilter`, `JsonLogFormatter` / `RedactingTextFormatter` (redacting tracebacks & `stack_info`), `RedactingSpanExporter`, SDK `redact_secret()`, static auth/adapter error messages, and `redact_string()` on exception details.
19. **How would you debug a failing API request?** Start with `X-Correlation-ID` from the response header; search structured logs and `audit_events` by `correlation_id`; inspect `ActionRequest`/`Execution`/`ExecutionAttempt` statuses; check Prometheus metrics / OTel trace (`trace_id`); and review `/ready` for DB/Redis state.
20. **How would you test the integration?** Layer unit tests (`MockTransport` for SDK/adapters), security tests (`test_phase3b*`, `test_phase3c_hardening.py`, `test_oidc_rbac_security.py`, `test_idempotency_security.py`), live PostgreSQL/Redis integration tests (`test_langgraph_refund_agent_integration.py`, `test_week8_e2e_stripe_scenarios.py`, `test_rate_limit_redis.py`), and subprocess failure-injection tests.

---

## 9. Practical Debugging Scenarios

| Situation | First Places to Check (Actual Modules) |
| --- | --- |
| **Agent receives HTTP `401`** | Check `Authorization: Bearer ag_...` format and duplicate headers (`app/modules/gateway/dependencies.py: _extract_bearer_token()`), key expiry/revocation/prefix match, `API_KEY_PEPPER` mismatch across environments, and `AUTH_FAILURE_AGENT` logs (note: returns `503` if Redis is down in `production`). |
| **Agent receives HTTP `409` idempotency conflict** | Compare `requested_payload`, `action_type`, `name`, `description`, and `context` against the original submission using `canonical_request_fingerprint()` / `action_matches_request()` (`app/modules/gateway/service.py`). Ensure caller/LangGraph resume reuses the exact same `idempotency_key` for identical intent and mints a new key only for a genuinely new action. |
| **API request times out** | Check whether timeout occurred at `POST /actions` (retry safely with the **same** `Idempotency-Key`), `POST /execute` (do **not** retry blindly—check `GET /actions/{id}/execution` and `ExecutionAttempt.status`), or inside `SubprocessExecutionRunner` (`app/modules/execution/isolation/runner.py`). Check `GET /executions/{id}/diagnosis` and `audit_events` for `HardExecutionTimeout` / `StaleAttemptTimeout`. |
| **Database transaction fails** | Inspect `get_db()` rollback logs (`app/db/session.py`), `/ready` database check, SQLAlchemy exception class in structured logs (never leaks raw SQL to clients), lock contention (`SELECT ... FOR UPDATE` ordering), or Alembic revision drift (`uv run alembic current` vs. `d7f2a9c4b1e8`). |
| **Redis becomes unavailable** | Check `/ready` (`checks.redis == "unavailable"`), `DistributedRateLimiter._log_decision()` (`app/core/rate_limit/limiter.py`), `REDIS_URL` / `REDIS_PASSWORD` rotation in `app/core/rate_limit/redis_client.py`, and expect `503` on fail-closed scopes (`AGENT_SENSITIVE_SUBMIT`, `EXECUTION_EXECUTE`, `REVIEWER_APPROVAL`, `REVIEWER_RECOVERY_EXECUTE`, `AUTH_FAILURE_REVIEWER`, and prod `AUTH_FAILURE_AGENT`) while read-only diagnosis/reconciliation/dashboard remain online. |
| **SDK receives unexpected response** | Inspect `AgentGuardAPIError.status_code`, `code`, `correlation_id`, and `details` (`sdk/python/agentguard/exceptions.py`), check whether a reverse proxy returned HTML (e.g. `413`/`502`), verify `AGENTGUARD_BASE_URL` matches API prefix, and verify `model_validate()` schema compatibility in `sdk/python/agentguard/models.py`. |
| **LangGraph tool execution fails** | Check `ProtectedToolResult.outcome` (`ERROR` vs. `BLOCKED` vs. `APPROVAL_REQUIRED` vs. `UNKNOWN`) and `error_code` (`integrations/langgraph/protected_tool.py`), verify `assert_clean_refund_state()` didn't reject a forbidden key (`ProtectedExecutionBypassError`), confirm `action_type` is registered in `build_adapter_registry(get_settings())` (missing → `422 UNSUPPORTED_ACTION_TYPE`), and verify `AGENTGUARD_API_KEY` belongs to an `ACTIVE` agent with matching policies. |

---

## 10. Related Documentation

- [Project Architecture Interview Guide (Step 9G-1)](README.md)
- [Architecture Documentation Index](../architecture/README.md)
- [Security Architecture](../architecture/security-architecture.md)
- [Week 6 Python SDK](../week6-python-sdk.md)
- [Week 6 LangGraph Integration](../week6-langgraph-integration.md)
- [Week 8 End-to-End Demo Guide](../week8-end-to-end-demo-guide.md)
