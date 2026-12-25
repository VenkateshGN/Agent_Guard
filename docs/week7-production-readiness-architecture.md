# AgentGuard — Week 7, Step 7A: Production Readiness Assessment & Architecture Design

**Status:** DESIGN ONLY (no application code, ORM models, migrations, `.env`, or dependencies modified)  
**Baseline:** `master` at `e900dfd Add AgentGuard React dashboard and integration review` (Weeks 1–6 committed & pushed)  
**Alembic head:** `c4d9e8f1a2b3`  
**Core question preserved:** *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

---

## 1. Existing Platform Assessment & Verified Limitations

### Architecture That MUST Remain Unchanged
Verified directly in source code (`app/`, `sdk/python/`, `integrations/langgraph/`, `frontend/`):
- **Modular monolith** (FastAPI + Pydantic v2 + synchronous SQLAlchemy 2.0 + Alembic + PostgreSQL 16; `39` paths / `41` operations; zero circular imports).
- **One logical `Execution` per `ActionRequest`** (`UniqueConstraint("action_id")`) with stable AgentGuard-owned `executions.idempotency_key` (`ag_exec_<hex>`, globally unique across attempts, never copied from caller `action_requests.idempotency_key`).
- **Three-phase Execution Controller** (`app/modules/execution/service.py`): Phase 1 DB commit → Phase 2 adapter call outside DB transactions/locks → Phase 3 atomic outcome + audit commit.
- **No blind retries after ambiguous outcomes**: timeouts, network drops, and unhandled exceptions map to `TIMEOUT`/`UNKNOWN` (never `FAILED`); `AdapterResult.retryable` is informational only.
- **Explicit fail-closed `AdapterCapabilities`** (`app/modules/execution/adapters/base.py`): 5 boolean flags defaulting to `False` with invariant checks in `__post_init__`.
- **Canonical DB lock ordering** (`ActionRequest` → `Execution` → `ExecutionAttempt` / `RecoveryDecision`), **composite FK** (`fk_recovery_decisions_execution_attempt_same_exec`), and **partial unique index** (`uq_recovery_decisions_one_active_per_execution`).
- **Persistent claim leases** in `audit_events` for verification and reconciliation, plus Week 5 cancellation-race guards and `ReconciliationService` completion hook.
- **Peppered HMAC-SHA256 agent API keys** (`app/modules/gateway/dependencies.py`) with non-unique prefix lookup, constant-time `hmac.compare_digest()`, dummy-check on unknown prefix, and duplicate-header rejection.
- **Append-only `AuditRepository`**, strict dashboard DTO allowlisting, `sanitize_reason_text()`, and client-side `redactSensitive()` / `redactSensitiveText()`.

### Verified Production-Readiness Blockers & Gaps
1. **Shared reviewer key authentication** (`app/modules/approvals/dependencies.py`): uses single server-side `REVIEWER_API_KEY` + caller-asserted `X-Reviewer-ID`. Cannot prove individual human identity, revoke a single reviewer, or enforce RBAC. Reused by approvals, execution ops, diagnosis, recovery, and dashboard routers.
2. **Mock-only external execution** (`app/modules/execution/adapters/registry.py`): `DEFAULT_ADAPTER_REGISTRY` registers only `MockExecutionAdapter()`. No real external business adapter exists. `AdapterRegistry.get()` returns the first matching adapter by registration order (latent overlap risk with multiple adapters).
3. **Cooperative-only timeout enforcement** (`app/modules/execution/service.py:242,310-316`): passes `timeout_seconds=settings.execution_timeout_seconds` inside `ExecutionCommand` and catches `TimeoutError`, relying entirely on the adapter to stop on time. A hung synchronous call can occupy a FastAPI worker thread indefinitely.
4. **Unused Redis infrastructure** (`docker-compose.yml:21-35`): Redis 7 runs with `--appendonly yes` (no auth/TLS configured), but no application code connects to it. No rate limiting or brute-force throttling exists.
5. **Manual-only sweeping & reconciliation** (`StaleAttemptDetector.sweep_stale`, `ReconciliationService.reconcile_unknown`, `ApprovalService.expire_overdue`): require explicit HTTP calls; no background worker process runs them automatically. `list_stale_started_attempts()` does not yet use `FOR UPDATE SKIP LOCKED`.
6. **Observability & deployment gaps**: `app/core/logging.py` already has `JsonLogFormatter` for `staging`/`production`, but lacks OpenTelemetry tracing, metrics, alerting, and a global log-redaction filter. `docker-compose.yml` only defines PostgreSQL 16 and Redis 7 (no API, worker, dashboard, TLS reverse proxy, or backup automation). `app/main.py` has no CORS middleware (dev relies on Vite proxy).
7. **Deferred Week 5 strategies**: `COMPENSATE` fails closed (`COMPENSATION_UNSUPPORTED`); `WAIT` is non-executable (`WAIT_DECISION_NOT_EXECUTABLE`) with no scheduled wakeup.

---

## 2. Production Authentication Architecture (OIDC + JWT + RBAC)

### Design Goals
- Replace shared `REVIEWER_API_KEY` + caller-asserted `X-Reviewer-ID` with cryptographically verified OIDC/JWT human identity and deterministic RBAC.
- **Preserve existing agent Bearer API-key authentication** (`Authorization: Bearer ag_<env>_<prefix>.<secret>`) so existing Python SDK and LangGraph users continue working without breaking changes.

### Human Reviewer Authentication Flow
1. **Identity Provider (IdP):** External OIDC-compliant IdP (e.g., Auth0, Okta, Keycloak, Entra ID, Google Workspace OIDC). AgentGuard does NOT store human passwords or implement its own password database.
2. **JWT Validation Middleware/Dependency (`app/core/oidc.py`):**
   - Validates `Authorization: Bearer <jwt>` against configured `OIDC_ISSUER`, `OIDC_AUDIENCE`, allowed algorithms (explicit asymmetric allowlist e.g. `RS256`/`ES256` — **never** `none` or `HS256` fallback), `exp`, `nbf`, `iat` (with bounded clock skew e.g. `<= 60s`), and cached JWKS keys (`kid` lookup with bounded refresh cooldown to prevent JWKS DoS).
   - **Never** trusts `X-Reviewer-ID` as identity when OIDC mode is active; `AuthenticatedReviewer.reviewer_id` is derived strictly from verified JWT `sub` (optionally paired with safe display claim stored only for UI display, while `sub` is written to immutable audit/approval/decision `approver_id` / `decided_by` / `actor_id`!).
3. **Agent vs. Human Isolation:**
   - Agent routes (`/api/v1/agents/me`, `/api/v1/actions/*`, `/api/v1/executions` agent-list) require **Agent API keys** (`ag_...` prefix check + HMAC verification).
   - Human/Admin routes (`/api/v1/approvals/*`, `/api/v1/executions/{verify,reconcile,sweep-stale,reconcile-unknown}`, `/api/v1/recovery-decisions/*`, `/api/v1/dashboard/*`) require **OIDC JWTs** (with strict prefix/format rejection: an `ag_...` key is ALWAYS rejected on human routes, and a JWT is ALWAYS rejected on agent routes!).
   - Dual-header ambiguity (`Authorization` + legacy `X-Reviewer-Key`) returns `401 AMBIGUOUS_AUTH_HEADERS`.

### Deterministic RBAC Roles
| Role Claim | Dashboard Read | Approve / Reject Actions | Execute Verify / Reconcile / Sweep | Manage Recovery Decisions | Admin / Config (Future) |
| --- | :---: | :---: | :---: | :---: | :---: |
| `viewer` | Yes | No | No | No | No |
| `reviewer` | Yes | Yes | No | Approve / Deny / Cancel | No |
| `operator` | Yes | No | Yes | Create / Execute Authorized | No |
| `admin` | Yes | Yes | Yes | All (still subject to policy & capabilities!) | Yes |

*Invariant:* RBAC roles never bypass Policy `DENY`, risk thresholds, adapter capability gates, or human-approval requirements.

### Token Expiry, Rotation & React Dashboard Session Handling
- **Short-lived access tokens:** `15 min` TTL; JWKS rotation handled automatically via `kid` refresh.
- **Dashboard session (zero secrets in `localStorage`/`sessionStorage`):**
  - Use **OIDC Authorization Code Flow with PKCE** terminating at a thin **Backend-for-Frontend (BFF)** session endpoint (or reverse-proxy OAuth2 proxy such as `oauth2-proxy`) that sets **`HttpOnly; Secure; SameSite=Lax`** encrypted session cookies with CSRF protection.
  - Access/refresh tokens stay **server-side** — JavaScript never handles raw tokens or secrets!

### Backward-Compatible Phased Migration Strategy
Config flag `REVIEWER_AUTH_MODE: Literal["legacy_shared_key", "hybrid", "oidc"]`:
- **Phase 1 (`legacy_shared_key`):** Default for existing local/test setups (zero break).
- **Phase 2 (`hybrid`):** Both OIDC JWT and legacy `X-Reviewer-Key` accepted during staging/rollout; legacy logins emit a deprecation metric + warning log (never logging the key).
- **Phase 3 (`oidc`):** Production hard cutover — `X-Reviewer-Key` rejected `401`; `REVIEWER_API_KEY` removed from prod secrets. Agent API-key auth stays unchanged throughout all three phases.

---

## 3. Real External Business Adapter Architecture

### Candidate Evaluation
| Criterion | **Payment Refund Sandbox (Stripe Test Mode)** | **Order Management API (Self-Hosted Sandbox)** | **Inventory Management API (Read-Only / Simple)** |
| --- | --- | --- | --- |
| Alignment with existing `ActionTypeSpec` | **Exact** (`payment.refund`, financial risk, high consequence) | Partial (requires new action specs) | Weak (mostly read-only; doesn't stress recovery) |
| Idempotency support | Native `Idempotency-Key` header on POST requests *(documented by Stripe)* | Must be self-designed | N/A for reads |
| Outcome lookup | Retrieve/list by ID or metadata *(must verify exact key-lookup contract)* | Full control over lookup endpoint | Low value |
| External realism | **High** — real network, TLS, rate limits (`429`), auth, timeouts, real failure codes | Medium (synthetic) | Low |
| Side-effect risk during MVP | **Zero real money** (isolated test-mode key) | Zero | Zero |

### Recommendation
Start with **Stripe Test-Mode Sandbox (`payment.refund` only)** as the first real external adapter (`StripeRefundTestAdapter`), keeping `MockExecutionAdapter` registered strictly for tests and `development` environments.

### Verified Properties vs. Assumptions Requiring Live Sandbox Validation
- **Verified design/documented properties:** Stripe test mode isolates charges/refunds from real funds; Stripe supports `Idempotency-Key` on `POST /v1/refunds`; Stripe returns distinct HTTP status classes (`400`/`402` client/business errors, `401`/`403` auth errors, `429` rate limits, `5xx` server errors).
- **Assumptions that MUST be verified experimentally before enabling capability flags:**
  1. Key retention window (Stripe typically retains idempotency keys for ≥24 h — exact behavior for failed/in-flight requests must be tested!).
  2. Whether a deterministic lookup by `idempotency_key` (e.g., via `metadata["agentguard_execution_id"]` search) provides **strong read-after-write consistency**. Stripe search APIs are eventually consistent!
  3. Therefore, **start conservative (fail closed):**
     ```python
     AdapterCapabilities(
         supports_outcome_lookup=True,  # only via direct GET when external_reference known or strongly consistent lookup
         supports_authoritative_absence=False,  # MUST remain False unless strong consistency is proven!
         supports_retry_after_absent=False,  # MUST remain False while absence is non-authoritative!
         supports_retry_after_failed=False,  # Enable only for proven zero-side-effect 4xx rejections
         supports_outcome_verification=True,  # GET /v1/refunds/{id} verifies amount, currency, status, charge
     )
     ```
  4. **Never** set `supports_authoritative_absence=True` on an eventually consistent search endpoint.

### Adapter Architecture Requirements
- **Registration & conflict prevention:** Upgrade `AdapterRegistry` (`app/modules/execution/adapters/registry.py`) to reject duplicate/overlapping registrations at startup and gate `MockExecutionAdapter` off in `staging`/`production` unless explicitly allowed.
- **Environment isolation:** Refuse to run a test-mode adapter with `agent_environment == "production"` or a live-mode key in `development`/`staging`!
- **Secret management:** Adapter credentials loaded via `SecretStr` from environment / KMS / Vault (never stored in DB payloads, `policy_snapshot`, `audit_events`, or logs).
- **Request/response validation:** Strict outbound schema validation (integer minor currency units, ISO currency code, bounded amount) and strict inbound parsing; malformed/unexpected payloads map to `UNKNOWN` (never `SUCCEEDED` or `FAILED`).
- **HTTP client hygiene:** Dedicated `httpx.Client` with explicit **separate** `connect`, `read`, `write`, and `pool` timeouts; automatic retries **disabled** inside `httpx` (AgentGuard owns all retry authorization!); TLS verification always enabled.
- **Error classification:**
  - `401`/`403` (before charge/refund creation) → `FAILED` (`AuthenticationError` / `AuthorizationError`) **only** when provider guarantees zero side effect.
  - `400`/`422` parameter rejection → `FAILED` (`ValidationError`).
  - `402` / business decline → `FAILED` (`BusinessRejection`).
  - `429` → `FAILED` only if provider explicitly guarantees request was rejected pre-execution; otherwise `UNKNOWN`.
  - `5xx`, read timeout, connection reset mid-write, JSON decode error → **`UNKNOWN` / `TIMEOUT`**.
- **Verification:** `verify()` performs `GET /v1/refunds/{external_reference}` and checks `status`, `amount`, `currency`, and `charge`/`order_id` against internally derived `expected_state`. Never persists `safe_summary`.

---

## 4. Hard Execution Timeout Enforcement

### Problem
In `app/modules/execution/service.py:310-316`, `adapter.execute(command)` runs synchronously inside the calling thread and trusts the adapter to honor `command.timeout_seconds`. Python cannot forcefully interrupt a blocked thread inside a C extension or hung socket without process-level isolation.

### Recommended Architecture (Two-Layer Defense — No Microservices Needed)
1. **Layer 1 — Strict Transport Timeouts (fast path):** Every real HTTP adapter enforces `httpx.Timeout(connect=..., read=..., write=..., pool=...)` bounded below `settings.execution_timeout_seconds`.
2. **Layer 2 — Subprocess Execution Isolation with Hard Wall-Clock Deadline (guaranteed path):**
   - Execute `adapter.execute(command)` in a dedicated **bounded worker subprocess** (or small pre-warmed `ProcessPoolExecutor` / isolated child process supervisor with explicit PID termination).
   - Parent supervisor enforces `deadline = settings.execution_timeout_seconds` using `wait(timeout=deadline)`.
   - On deadline breach:
     1. Send graceful cancel/terminate (`SIGTERM` / `terminate()`).
     2. Wait short grace window (e.g., `2 s`).
     3. Force-kill child process (`SIGKILL` / `kill()`) so worker capacity is immediately reclaimed.
     4. Return `AdapterResult(outcome=AdapterOutcome.TIMEOUT, error_type="HardExecutionTimeout")` → Phase 3 commits `Execution.status = UNKNOWN`, `ExecutionAttempt.status = TIMEOUT` (or `UNKNOWN` if worker died mid-flight).
   - **Why NOT `ThreadPoolExecutor` + `future.result(timeout=...)`?** A timed-out thread keeps running invisibly, leaking threads, sockets, and memory under repeated hangs.
   - **Crash & external-continuation semantics:** Even after the child process is killed, the **external provider may still complete the request**. Therefore:
     - **Never** blindly retry after hard timeout.
     - Keep `executions.idempotency_key` immutable and unchanged across all future reconciliation/retry attempts.
     - Enqueue/leave `Execution.status = UNKNOWN` for **Reconciliation before Retry** (existing Week 4/5 invariant).
     - If the FastAPI host itself crashes after Phase 1 commit, `StaleAttemptDetector.sweep_stale()` transitions the stale `STARTED` attempt to `UNKNOWN` safely.
   - **Data minimization across IPC:** Send only the typed `ExecutionCommand` payload; never pass `API_KEY_PEPPER`, `DATABASE_URL`, or `REVIEWER_API_KEY` into the adapter subprocess environment (explicit minimal env allowlist!).

---

## 5. Redis-Backed Rate Limiting Architecture

### Goals
Use the already-running Redis 7 instance (with production `requirepass` + TLS!) to enforce distributed, atomic rate limits across multiple FastAPI replicas without adding extra infrastructure.

### Limits & Key Design (Zero Raw Secrets in Keys)
Never store raw API keys, raw JWTs, or raw `Idempotency-Key` values in Redis keys or logs. Derive keys with HMAC/SHA-256 hashes (reusing `API_KEY_PEPPER` for keying failed-auth buckets so attackers cannot probe keys offline):

| Limit Scope | Key Pattern | Example Default | Behavior |
| --- | --- | --- | --- |
| Agent API key (general) | `ag:rl:agent:{agent_id}` | `120 req / 60s` | Protects Gateway & read endpoints |
| Sensitive action types (e.g. `payment.refund`, `payment.payout`) | `ag:rl:action:{agent_id}:{action_type}` | `10 req / 60s` | Limits blast radius of runaway loops |
| Expensive operations (`/execute`, `/evaluate`, `/verify`, `/reconcile`) | `ag:rl:exec:{agent_id}` | `20 req / 60s` | Protects DB & adapter capacity |
| Reviewer identity (verified `sub`) | `ag:rl:rev:{sha256(reviewer_id)[:16]}` | `120 req / 60s` | Protects approvals & dashboard |
| Failed authentication (IP + hashed credential prefix) | `ag:rl:authfail:{sha256(client_ip)[:16]}` | `20 fails / 300s` | Throttles brute-force & credential stuffing |

### Atomic Implementation & TTLs
- Implement a **fixed-window counter or sliding-window log via a single Redis Lua script** (`EVALSHA`) executing `INCR` + conditional `EXPIRE` atomically so keys can never become immortal without TTL even on crash.
- Use `window_seconds + 1` TTL for clean expiry and zero unbounded Redis growth.
- Return canonical **HTTP `429 Too Many Requests`** with `RATE_LIMIT_EXCEEDED` error envelope, `X-Correlation-ID`, and standard `Retry-After`, `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` headers.

### Fail-Open vs. Fail-Closed Policy (Explicit Risk Trade-Off)
- **Normal read / dashboard / low-risk routes:** **Fail-open** with loud `rate_limiter_unavailable` metric + structured warning log so a transient Redis blip doesn't take down visibility or safe reads.
- **High-risk financial actions (`/execute` on `payment.*`) and repeated failed-auth protection:** **Configurable `RATE_LIMIT_FAIL_MODE`**, recommending **fail-closed (`503`)** on production financial execution and bounded in-process fallback throttling on failed auth when Redis is unreachable.

---

## 6. Background Reconciliation & Scheduling Worker

### Deployment Model (Simple & Maintainable — No Kafka/Celery Needed)
Run a **single separate Python worker process** (`python -m app.worker`) built from the existing codebase, sharing PostgreSQL 16 and Redis 7 (added as a `worker` service in `docker-compose.yml`). Uses a bounded polling loop with jitter, graceful `SIGTERM` shutdown, and health heartbeat.

### Scheduled Tasks
| Task | Reuses Existing Service | Default Cadence | Safety Mechanism |
| --- | --- | --- | --- |
| Stale `STARTED` attempt sweep | `StaleAttemptDetector.sweep_stale()` | `15s` | Canonical locks + `FOR UPDATE SKIP LOCKED` candidate query (small optimization) |
| `UNKNOWN` / expired `RECONCILING` sweep | `ReconciliationService.reconcile_unknown()` | `30s` | Existing persistent `execution.reconciliation_attempted` claim leases + backoff + max attempts |
| Expired approval cleanup | `ApprovalService.expire_overdue()` | `30s` | Atomic `EXPIRED` + `ESCALATED` + audit commit under lock |
| Scheduled retry backoff follow-up | `RecoveryDecisionService` (query `APPROVED` `RETRY` past `earliest_retry_at`) | `30s` | Still re-validates policy, capabilities, attempt limits, and lock state before Phase 1! |
| `WAIT` decision review reminder / expiry | Read-only surfacing + future wakeup table | `60s` | `WAIT` stays non-executable until an explicit future wakeup design authorizes re-diagnosis |

### Multi-Worker Concurrency & Crash Guarantees
- **Multiple workers never double-execute:** PostgreSQL `FOR UPDATE SKIP LOCKED` for candidate selection + existing row locks (`ActionRequest` → `Execution` → `ExecutionAttempt`/`RecoveryDecision`) + persistent claim lease tokens in `audit_events` (`claim_token` verified on finalization!).
- **Worker crash:** Unfinished claim lease expires after grace window (`stale_reconciliation_grace_seconds` / `stale_attempt_grace_seconds`), allowing the next healthy worker to reclaim and continue safely without repeating provider writes.
- **No duplicate side effects:** Worker NEVER calls `adapter.execute()` on `UNKNOWN` or stale attempts — only `ReconciliationService` (`adapter.reconcile()`) runs, and any `RETRY` must pass existing `RecoveryDecisionService` authorization, policy snapshot, and capability checks.
- **Backpressure & poison-pill protection:** Per-batch `limit`, exponential backoff on repeated `INDETERMINATE` results, and hard stop at `reconciliation_max_attempts` transitioning to `ESCALATED` for human review.

---

## 7. Observability Architecture (OpenTelemetry + Structured Logs)

### Strategy
Build on existing `app/core/logging.py` (`JsonLogFormatter`) and `X-Correlation-ID` propagation using OpenTelemetry SDK (`opentelemetry-api`, `opentelemetry-sdk`, `opentelemetry-exporter-otlp`, FastAPI/SQLAlchemy/httpx instrumentation) — vendor-neutral (exports to Grafana Tempo/Loki/Prometheus, Jaeger, Datadog, Honeycomb, etc.).

### Redaction First (Hard Rule)
- **Zero** API keys, `key_prefix`, `key_hash`, `API_KEY_PEPPER`, `REVIEWER_API_KEY`, JWTs, `Authorization` headers, `claim_token`, caller/internal `idempotency_key`, raw payloads, or provider bodies in logs, spans, attributes, or metrics!
- Install a **custom OTel `SpanProcessor` + `logging.Filter`** reusing `app/modules/safety/secrets.py` patterns and dashboard allowlist keys to scrub attributes before export.
- Bound metric label cardinality (NEVER put `action_id`, `execution_id`, `correlation_id`, or `agent_name` as Prometheus/OTel metric labels — keep those in traces/logs only!).

### Key Telemetry Signals
- **Distributed Trace Span Hierarchy (per action lifecycle):**
  `http.request` → `agentguard.evaluate` (`safety`, `policy`, `risk`) → `agentguard.approval` → `agentguard.execution.phase1` → `agentguard.adapter.execute` (latency, outcome enum, `attempt_number`) → `agentguard.execution.phase3` → `agentguard.verify` / `agentguard.reconcile` → `agentguard.diagnosis` → `agentguard.recovery`.
- **Core Metrics:**
  - `agentguard_actions_total{action_type, decision}`
  - `agentguard_execution_duration_seconds{adapter, outcome}` (histogram)
  - `agentguard_executions_unknown_gauge` (current stuck `UNKNOWN` count)
  - `agentguard_reconciliation_total{adapter, outcome}`
  - `agentguard_verification_total{adapter, outcome}`
  - `agentguard_recovery_decisions_total{recovery_action, status}`
  - `agentguard_auth_failures_total{auth_type, reason}`
  - `agentguard_rate_limit_hits_total{scope, fail_mode}`
  - `agentguard_worker_last_heartbeat_timestamp{task}`
- **Initial Production Alerts:**
  - Stuck `UNKNOWN` execution age `> 15 min` (page/high).
  - Reconciliation failure / exhausted rate `> 0` in 15 min (high).
  - Verification `DISCREPANCY` count `> 0` (critical — possible financial mismatch!).
  - Worker heartbeat missing `> 2 min` (high).
  - Auth failure spike / `503` unconfigured rate `> 0` (high).
  - DB pool exhaustion or `/ready` non-200 (critical).
- **Dashboard Health Indicators:** Extend `/api/v1/dashboard/overview` later with safe aggregate booleans/timestamps (`worker_healthy`, `redis_connected`, `oldest_unknown_age_seconds`) — zero secrets or internal hostnames.

---

## 8. Prioritized Week 7 Implementation Roadmap

Ordered strictly by **(1) security & correctness → (2) real-world integration → (3) execution reliability → (4) operational automation → (5) observability & deployment**:

| Step | Objective | Primary Modules Affected | New Dependencies | DB Migration? | Key Security / Correctness Considerations | Acceptance Criteria & Required Tests | Depends On |
| --- | --- | --- | --- | :---: | --- | --- | --- |
| **7B** | **OIDC/JWT Auth, RBAC & BFF Dashboard Session** | `app/core/config.py`, `app/core/oidc.py` (new), `app/modules/approvals/dependencies.py`, `app/modules/dashboard/`, `frontend/src/hooks/useAuth.tsx` | `pyjwt[crypto]` (or `authlib`) | No *(optional later for role audit)* | Explicit asymmetric alg allowlist, JWKS cache bounds, reject `ag_` keys on human routes, never trust caller `X-Reviewer-ID` in OIDC mode, `HttpOnly; Secure; SameSite=Lax` cookies, `legacy`/`hybrid`/`oidc` cutover flag | Unit + security tests (expired/wrong-aud/alg-none/JWKS-rotation/RBAC-matrix/hybrid-mode); agent SDK tests unaffected; dashboard login works with mock IdP | 7A |
| **7C** | **Hard Execution Timeout Isolation** | `app/modules/execution/timeout_runner.py` (new), `app/modules/execution/service.py`, `app/core/config.py` | None (stdlib `subprocess` / `multiprocessing`) | No | Minimal env allowlist in child process (no DB URL/pepper/keys), kill + reclaim zombie workers, map timeout strictly to `UNKNOWN`, preserve `executions.idempotency_key` | Integration test with intentionally hung adapter exceeding deadline → killed promptly, DB stays `UNKNOWN`, zero duplicate execution, no leaked worker processes | 7A |
| **7D** | **First Real Business Adapter (`StripeRefundTestAdapter`)** | `app/modules/execution/adapters/stripe_refund.py` (new), `app/modules/execution/adapters/registry.py`, `app/core/config.py` | None (`httpx` already installed!) | No | Test-mode key check vs `agent_environment`, disable `httpx` auto-retries, separate connect/read/write timeouts, conservative `AdapterCapabilities` (`supports_authoritative_absence=False` unless proven), secret redaction | Unit tests (recorded HTTP fixtures for 200/400/401/402/429/5xx/timeout/malformed JSON) + opt-in live Stripe test-mode sandbox verification | 7C |
| **7E** | **Redis-Backed Rate Limiting & Redis Hardening** | `app/core/rate_limit.py` (new), `app/main.py`, `app/core/config.py`, `docker-compose.yml` | `redis>=5.0,<6.0` | No | Atomic Lua script + TTL, hashed keys (no raw secrets), `429` + `Retry-After`, fail-closed option for production financial execution, Redis `requirepass` + TLS config | Unit + live Redis 7 concurrency tests (atomic parallel bursts, TTL expiry, Redis-down fail-open vs fail-closed, secret non-exposure in Redis keys) | 7B |
| **7F** | **Background Reconciliation & Scheduling Worker** *(Implemented)* | `app/workers/`, `app/db/models/background_job.py`, `alembic/versions/d7f2a9c4b1e8_create_background_jobs_table.py`, `docker-compose.yml` | None | Yes (`background_jobs`, rev `d7f2a9c4b1e8`) | PostgreSQL-backed durable jobs, `FOR UPDATE SKIP LOCKED`, `claim_generation` lease fencing, graceful `SIGINT`/`SIGTERM`, never blind-retry `UNKNOWN`, preserve `WAIT` deferral & Stripe safety, dead-letter escalation, heartbeat metrics | Unit + live PG16 multi-worker concurrency tests (dedup, `SKIP LOCKED`, expired lease reclaim, stale-owner fence, stale scan, Stripe 404 safety, concurrent approval expire, `WAIT` scheduling) | 7C, 7D |
| **7G** | **OpenTelemetry Observability, Deployment & Backups** *(Implemented)* | `app/core/redaction.py`, `app/core/telemetry.py`, `app/core/metrics.py`, `app/core/logging.py`, `app/main.py`, `Dockerfile.api`, `Dockerfile.worker`, `deploy/nginx/agentguard.conf`, `docker-compose.prod.yml` | `opentelemetry-{api,sdk,exporter-otlp-proto-http}`, `prometheus-client` | No | Centralized secret redaction, bounded Prometheus labels, bearer-protected `/metrics`, non-root pinned images, explicit CORS + opt-in trusted proxy CIDRs, Nginx TLS + `oauth2-proxy` BFF contract, verified `pg_dump`/`pg_restore` drill | Observability/redaction/CORS/proxy/health/metrics tests, Docker image builds, non-root UID check, live backup & isolated restore verification | 7B–7F |

---

## 9. Key Security & Reliability Risks (Step 7A Watchlist)

1. **False `supports_authoritative_absence=True` on eventually consistent APIs** → would cause duplicate refunds on retry. *Mitigation:* keep `False` until proven by live read-after-write consistency tests.
2. **Subprocess isolation overhead / pickling bugs** → keep IPC messages pure typed JSON/dataclass dicts; benchmark startup cost with pre-warmed worker pool.
3. **Hybrid auth mode left enabled in production** → emit loud startup warning + alert metric if `REVIEWER_AUTH_MODE != "oidc"` in `app_env == "production"`.
4. **Redis outage causing blind fail-open on financial execution** → default `RATE_LIMIT_FAIL_MODE=closed` for `payment.*` execution in production.
5. **High-cardinality OTel labels causing metrics cost explosion** → enforce strict label allowlist in unit tests.
6. **Unintended secret leakage through newly added HTTP adapter logs / OTel spans** → disable raw `httpx` request/response body logging and apply global scrubbing filter.
7. **Deferred scope explicitly NOT pulled into Week 7 core:** Kubernetes, Kafka, microservices split, `COMPENSATE` execution engine, and arbitrary LLM-driven recovery decisions.
