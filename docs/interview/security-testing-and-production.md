# AgentGuard — Security, Testing & Production Engineering Interview Guide

Source-verified interview reference for **AgentGuard** (`week9-security-hardening`, commit `2a53953`). Every file path, class, function, header, Dockerfile detail, and test reference was verified directly against the repository. *(Auth lives in `app/core/security.py`, `app/core/oidc.py`, `app/core/rbac.py`, `app/modules/gateway/dependencies.py`, and `app/modules/approvals/dependencies.py`—there is no `app/modules/authentication/` directory.)*

---

## A. Authentication & Authorization

- **Agent API keys (`app/core/security.py`, `app/modules/gateway/dependencies.py`):**
  - Format: `ag_{env}_{prefix}.{secret}` generated via `generate_api_key()` (CSPRNG; printed once by `app/cli.py`, never stored or recoverable).
  - Hashing: `compute_api_key_hash()` uses **peppered HMAC-SHA256 or HMAC-SHA512** (`api_key_pepper` `>= 32` chars, validated by `_validate_pepper()`).
  - Verification: `parse_api_key_prefix()` looks up active candidates; `verify_api_key_hash()` compares in constant time with `hmac.compare_digest()`. Unknown prefixes run `perform_dummy_key_check()` to blunt timing differences. Prefix collisions fail closed.
- **Reviewer authentication modes (`app/modules/approvals/dependencies.py`):**
  - `legacy_shared_key`: `X-Reviewer-Key` + caller-supplied `X-Reviewer-ID` (grants `ADMIN`). **Prohibited in `APP_ENV=production`.**
  - `hybrid`: accepts either legacy header or OIDC Bearer JWT. **Prohibited in `APP_ENV=production`.**
  - `oidc`: mandatory in `APP_ENV=production` (enforced by both `Settings.validate_oidc_settings()` and `app/main.py:lifespan()`).
- **OIDC/JWT & JWKS (`app/core/oidc.py`):**
  - `OIDCVerifier.verify_token()` checks max JWT length (`8192`), 3 dot-separated segments, no control chars, `typ` in `{None, "JWT", "at+jwt"}`, `alg` allowlist `{"RS256", "ES256"}`, valid `kid`, signature, and required claims `exp`, `iat`, `sub`, `iss`, `aud` (plus `verify_nbf=True`).
  - `JWKSCache` enforces single-flight refresh (lock-free HTTP I/O using `_refresh_in_progress` + `threading.Event`), refresh cooldown (`min_refresh_interval_seconds=30`) even on empty/failed fetches, post-fetch monotonic timestamps, `verify=True`, `follow_redirects=False`, **128 KiB streaming byte cap** (`MAX_JWKS_RESPONSE_BYTES`), JWK `alg`↔`kty` matching, RSA `>= 2048` bits, and EC `SECP256R1`.
- **RBAC (`app/core/rbac.py`):** Four roles (`viewer`, `reviewer`, `operator`, `admin`) mapped deterministically via `ROLE_PERMISSIONS`. `parse_roles()` fails closed on missing/empty/unknown role claims. RBAC never overrides policy `DENY`, risk thresholds, or human approval gates.
- **Agent vs. reviewer authorization:** Agent routes scope strictly to `auth.agent.id` (cross-agent IDs return `404` to avoid IDOR). Reviewer routes require verified RBAC permissions (`Permission.*`). Agents cannot approve their own actions.

---

## B. API Security

- **Request validation:** Strict Pydantic v2 schemas (`extra="forbid"` on security-critical payloads, `MAX_JSON_DEPTH = 32`, `StripeRefundPayload` mandatory positive integer `amount`).
- **Body size & pagination limits:** Pure ASGI `RequestBodySizeLimitMiddleware` (`app/core/http_middleware.py`) rejects bodies exceeding `max_request_body_bytes` (`1,048,576` B default) with `413` *before* JSON parsing. `app/core/pagination.py` caps `offset <= MAX_PAGE_OFFSET` (`10,000`).
- **Security headers:**
  - `SecurityHeadersMiddleware` (`app/core/http_middleware.py`): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Cache-Control: no-store`, and `Strict-Transport-Security: max-age=63072000; includeSubDomains` (`APP_ENV=production` only).
  - Nginx (`deploy/nginx/agentguard.conf`): adds `Content-Security-Policy: default-src 'self'; frame-ancestors 'none';` and `client_max_body_size 1m`.
- **Production docs exposure:** `app/main.py:create_app()` disables `/docs`, `/redoc`, and `/openapi.json` when `APP_ENV=production`.
- **Header parsing & auth-failure throttling:** Duplicate `Authorization` headers are rejected on agent, reviewer, dual-auth (`extract_dual_auth_bearer_token()`), and `/metrics` endpoints. Malformed/missing/invalid credentials invoke `check_auth_failure_limit()`.
- **Rate-limit classification & Redis fail modes (`app/core/rate_limit/policies.py`):**
  - Canonical `FINANCIAL_ACTION_NAMESPACES = {"payment", "billing", "refund", "payout", "invoice"}` shared across rate-limit, risk, and recovery modules.
  - **Fail closed (`503`):** `AGENT_SENSITIVE_SUBMIT`, `EXECUTION_EXECUTE`, `REVIEWER_APPROVAL`, `REVIEWER_RECOVERY_EXECUTE`, `AUTH_FAILURE_REVIEWER`, and `AUTH_FAILURE_AGENT` in `production` (default; `rate_limit_enabled=False` prohibited in `production`).
  - **Fail open:** `AGENT_READ`, `RECONCILIATION`, `DIAGNOSIS_READ`, `REVIEWER_VERIFY`, `REVIEWER_RECOVERY`, `DASHBOARD_READ`, `DASHBOARD_AUDIT_READ`.
  - `X-Forwarded-For` parsed right-to-left stripping `trusted_proxy_cidrs`.

---

## C. SSRF & Outbound URL Security (`app/core/url_security.py`)

- **Validated endpoints:** `oidc_issuer`, `oidc_jwks_url`, `stripe_api_base_url`, and `otel_exporter_otlp_endpoint` in `Settings` (plus defense-in-depth in `JWKSCache.__init__()` and `StripeRefundTestAdapter.__init__()`).
- **Structural checks (`validate_outbound_url()`):** `urlsplit` parsing, scheme allowlist (`https://` required in `staging`/`production`), non-empty hostname, valid port, no embedded credentials (`user:pass@` or `@` in netloc), no fragments, no query strings on base URLs, no control chars/internal whitespace.
- **IP & hostname blocks:** Rejects cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `metadata`, `instance-data`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, IPv4-mapped `::ffff:169.254.169.254`), unspecified (`0.0.0.0`, `::`), multicast, and reserved IPs. RFC1918 private IPs and internal Docker hostnames remain allowed for legitimate operator-configured IdPs/collectors.
- **Redirects:** `follow_redirects=False` is set explicitly on the outbound HTTPX clients in `oidc.py` and `stripe_refund.py`. In `app/core/telemetry.py`, `OTLPSpanExporter` is configured only with `endpoint` and `timeout` (`otel_exporter_timeout_seconds`)—no explicit redirect override is set in code.
- **OTLP opt-in:** `otel_allow_insecure_http: bool = False` permits plaintext `http://` OTLP **only** for trusted internal collectors; it **never** weakens OIDC or Stripe validation.
- **Bounded response reads:** 128 KiB streaming cap in `oidc.py` (`MAX_JWKS_RESPONSE_BYTES`) and 256 KiB streaming cap in `stripe_refund.py` (`MAX_STRIPE_RESPONSE_BYTES`) covering both success and error responses before `json.loads()`.
- **Known limitation:** **No fetch-time DNS resolution or IP pinning exists** (DNS-rebinding protection is deferred).

---

## D. Secret Management & Redaction (`app/core/redaction.py`, `app/core/logging.py`, `app/core/telemetry.py`)

- **`SecretStr` settings:** `database_url`, `redis_url`, `redis_password`, `api_key_pepper`, `reviewer_api_key`, `metrics_auth_token`, `rate_limit_key_secret`, `stripe_test_api_key`.
- **Centralized patterns:** Redacts AgentGuard keys (`ag_*`, `ag_exec_*`), Stripe keys (`sk_*`, `rk_*`, `whsec_*`), GitHub (`ghp_`/`github_pat_`), AWS (`AKIA`), Slack (`xox[bp]-`), Google (`AIza`), bounded PEM private-key blocks, Bearer/Basic headers, JWTs, DB/broker URLs (`postgresql`, `mysql`, `mongodb`, `amqp`, `redis`), and colon/equals kv secrets (preserving key names via `\1\2[REDACTED]`).
- **PAN & key normalization:** `is_sensitive_key()` normalizes hyphens (`X-API-Key`, `X-Reviewer-Key`, `card-number`, `set-cookie`) and uses **exact token matching** for `"pan"` so `"pan"` / `"card_pan"` / `"user-pan"` are redacted while `span_id`, `span`, `company`, and `expand` stay visible.
- **Formatters, traces & errors:**
  - `JsonLogFormatter` (`staging`/`production`) redacts messages, extras, `exc_info`, `exc_text`, and `stack_info`.
  - `RedactingTextFormatter` (`development`/`test`) redacts tracebacks and `stack_info`.
  - `RedactingSpanExporter` rebuilds public OpenTelemetry `ReadableSpan` objects before export (no private SDK internals).
  - Exception handlers strip `input` and redact `loc`, `msg`, and `HTTPException.detail`.
  - Dashboard APIs project `audit_events.event_data` through `_ALLOWED_AUDIT_KEYS` + `redact_string()`.
- **Never log:** Raw API keys, JWTs, Authorization headers, `api_key_pepper`, `executions.idempotency_key`, raw `requested_payload`, or raw provider error bodies.
- **Remaining limitations:** Regex/key redaction is defense-in-depth (cannot catch arbitrary custom secret formats); DB-level immutability triggers (`L-01`) and frontend recursive redaction hardening (`L-05`) are deferred.

---

## E. Testing Strategy

- **Unit tests (`tests/unit/`):** Pure logic (safety, policy, risk, diagnosis, recovery policy, expected state, JWKS cache, SDK, LangGraph, rate-limit policy, observability redaction, Stripe adapter via `MockTransport`).
- **Integration tests (`tests/integration/`):** Live PostgreSQL 16 and Redis 7 (`test_gateway_api.py`, `test_execution_api.py`, `test_execution_isolation_db.py`, `test_recovery_end_to_end.py`, `test_recovery_lifecycle_races.py`, `test_worker_db.py`, `test_rate_limit_redis.py`, `test_phase3a_reliability_db.py`, `test_langgraph_refund_agent_integration.py`, `test_week8_e2e_stripe_scenarios.py`).
- **Security regression tests (`tests/security/` — 18 files):** Covers auth, authz, IDOR, approvals, dashboard projection, diagnosis, execution ops, idempotency, info disclosure, input bounds, OIDC/RBAC, rate limiting, and Phases 3B–3C (`test_phase3b2_m06_security.py`, `test_phase3b3_m07_security.py`, `test_phase3b4_l06_security.py`, `test_phase3c_hardening.py`).
- **Verified project regression history:**
  - Week 8 baseline (`f12d11b`): `577 passed, 1 skipped`
  - Phase 3B (`67dca62`): `679 passed, 1 skipped`
  - Phase 3C (`225db16`): **`708 passed, 1 skipped, 1 warning`** (sole skip: opt-in live Stripe Test Mode at `tests/unit/test_stripe_refund_adapter.py:353`; sole warning: `LangChainPendingDeprecationWarning`), Ruff clean across 262 files.
- **Mocked vs. live provider limits:** Loopback mocks (`examples/local_stripe_provider/`) validate HTTP timeouts, retries, idempotency headers, and error envelopes deterministically, but cannot guarantee every nuance of live Stripe behavior (e.g., eventual consistency, rate-limit headers, real network TLS middleboxes).

---

## F. Production Engineering

- **Docker images (`Dockerfile.api`, `Dockerfile.worker`):** Multi-stage builds, pinned `python:3.12.10-slim-bookworm` + `uv:0.12.23`, `uv sync --frozen --no-dev --no-install-project`, non-root `agentguard` (`UID/GID 10001`), `STOPSIGNAL SIGTERM` on worker, and built-in `HEALTHCHECK`s.
- **Production Compose (`docker-compose.prod.yml`):** 5 services (`postgres`, `redis`, `api`, `worker`, `nginx`). `postgres`, `redis`, and `worker` sit strictly on `internal: true` (no published DB/Redis ports, no outbound internet on `worker`). `api` bridges `edge` and `internal`.
- **Nginx edge (`deploy/nginx/agentguard.conf`):** TLS 1.2/1.3 termination, HTTP→HTTPS redirect, CSP header, `client_max_body_size 1m`, blocks public `/metrics` (`403`), rewrites `X-Forwarded-For` to `$remote_addr`.
- **Observability & probes:**
  - `GET /health` (liveness, independent of DB/Redis).
  - `GET /ready` (PostgreSQL gate; advisory Redis status).
  - `GET /metrics` (API) & `:9101/metrics` (worker) — Bearer-protected via `METRICS_AUTH_TOKEN` (`>= 32` chars, duplicate header rejected, fails closed when unset).
  - Structured JSON logs (`staging`/`production`) + OpenTelemetry tracing (`OTEL_ENABLED=true`, explicit `otel_exporter_timeout_seconds`).
- **Backups (`docs/production-deployment-guide.md`):** `pg_dump -Fc` + isolated `pg_restore` drill (proposed targets: RPO `<= 15 min` requiring external WAL archiving, RTO `<= 30 min`).

---

## G. Honest Production Readiness Assessment

| Category | Status |
| --- | --- |
| **Implemented & verified locally** | HMAC auth, OIDC/JWT + RBAC (API), deterministic governance, 3-phase isolated execution, verification, diagnosis, recovery, `SKIP LOCKED` worker, Redis Lua rate limiting, URL validation, secret redaction, non-root Docker images, 708 passing backend tests. |
| **Test Mode / Demo only** | `StripeRefundTestAdapter` (hard-blocked in `APP_ENV=production`), `MockExecutionAdapter` (`development`/`test` only), `examples/local_stripe_provider/`. |
| **External deployment requirements** | Managed/external OIDC IdP, TLS certificates, secrets manager / rotated credentials, WAL archiving for PITR, Prometheus & OTLP collectors, externally hosted dashboard SPA / `oauth2-proxy`. |
| **Deferred controls** | Live production payment adapter, Stripe lookup-by-metadata, OIDC/BFF dashboard login UI, fetch-time DNS/IP pinning, `L-01`, `L-03` (multi-tenancy / four-eyes flag), `L-05`, `L-07`, `L-08`, `I-01`. |

- **Not approved for unsupervised real-money traffic** because no live production payment adapter exists and unknown-reference Stripe timeouts require operator reconciliation.
- **Exactly-once external execution is not guaranteed** across arbitrary HTTP providers.
- **Before live production launch, add:** vetted live provider adapter + reconciliation strategy, OIDC/PKCE BFF dashboard auth, optional four-eyes enforcement, DB immutability triggers, CI enforcement against silent PG/Redis test skips, and external monitoring/alerting + backup drills.

---

## H. 25 Security, Testing & Production Interview Q&As

1. **Why HMAC with a server-side pepper instead of plain SHA-256?** Even if `agent_api_keys` leaks, attackers cannot verify or brute-force hashes offline without `api_key_pepper`.
2. **Why `hmac.compare_digest()`?** Prevents byte-by-byte timing side-channel leaks during credential comparison.
3. **Why reject duplicate `Authorization` headers?** Prevents header-smuggling ambiguity between proxies and application code.
4. **Why restrict JWT `alg` to `RS256`/`ES256`?** Blocks algorithm-confusion attacks (`alg: none`, `HS256` signed with public key).
5. **Why enforce RSA ≥ 2048 and EC P-256 on JWKs?** Rejects weak cryptographic keys even if accidentally served by an IdP.
6. **Why validate JWT `typ`?** Rejects non-access tokens (e.g., `logout+jwt`) while remaining compatible with IdPs using `JWT`, `at+jwt`, or omitted `typ`.
7. **How does `JWKSCache` resist JWKS DoS?** Lock-free single-flight refresh prevents thundering herds, cooldown applies even when empty, and streaming 128 KiB cap prevents memory exhaustion.
8. **Why does `parse_roles()` fail closed?** Any missing, empty, or unknown role claim yields `None` → `403`, never defaulting to a permissive role.
9. **Difference between agent auth and reviewer auth?** Agent keys are HMAC-hashed API tokens scoped to `agent_id`; reviewer auth uses OIDC/JWT (mandatory in `production`) mapped to RBAC roles.
10. **Why fail closed on financial rate-limit scopes during Redis outage?** Prevents unbounded financial/approval/retry traffic if throttling breaks, while keeping read-only diagnosis/reconciliation online.
11. **Why parse `X-Forwarded-For` right-to-left?** Appending proxies put the real client IP at the rightmost untrusted hop; leftmost entries are client-spoofable.
12. **Why pure ASGI middleware for body size limits?** Rejects oversized bodies (`413`) *before* FastAPI/Pydantic buffers and parses JSON.
13. **Why disable `/docs` and `/openapi.json` in `production`?** Reduces reconnaissance surface (still protected by auth, defense-in-depth).
14. **Why isn't `validate_outbound_url()` full SSRF protection?** It blocks bad schemes, userinfo, fragments, query strings, metadata/unspecified IPs structurally on config URLs, but does not perform fetch-time DNS resolution or IP pinning.
15. **Why keep `otel_allow_insecure_http` isolated?** Lets trusted internal Docker collectors use HTTP without ever weakening OIDC or Stripe HTTPS enforcement.
16. **Why stop masking `"span_id"` in `redaction.py`?** Bare substring `"pan"` caused false positives on OpenTelemetry `span_id`; exact-token matching keeps `pan`/`card_pan` redacted and `span_id` observable.
17. **Why redact tracebacks in `development`/`test` too?** CI logs and shared terminals often capture dev/test tracebacks containing synthetic or real-looking connection URLs/tokens.
18. **Why multi-stage Docker images + non-root UID `10001`?** Drops build tools (`uv`, dev deps), shrinks attack surface, and limits container-escape blast radius.
19. **Why keep `worker` on `internal: true`?** Limits outbound network access for the background process; it needs PostgreSQL only (not public ingress).
20. **Why does `/ready` keep Redis advisory?** PostgreSQL holds all durable state; failing readiness on Redis outage would restart healthy pods unable to serve diagnosis/reconciliation.
21. **How is `/metrics` protected?** Bearer token (`>= 32` chars, constant-time compare, duplicate header rejected) on both API and worker, plus Nginx `403` on public `/metrics`.
22. **Why rebuild `ReadableSpan` in `RedactingSpanExporter`?** Uses strictly public OpenTelemetry APIs instead of fragile private `_dict`/`_lock` SDK internals.
23. **What's the risk of `pytest.skip` when Docker is down?** Creates silent false confidence in CI if integration/security suites skip quietly—CI must require live PG16/Redis7.
24. **Why verify backups in a *temporary* DB?** Proves dumps are restorable without risking overwriting the live database.
25. **Why isn't passing 708 tests equal to production readiness?** Tests prove implemented contracts in test/demo environments; real-money readiness requires a live provider adapter, OIDC/BFF UI, external ops monitoring, WAL/PITR, and operational drills.

---

## I. 11 Practical Security & Production Scenarios

| Scenario | Investigation | Likely Cause | Safe Remediation | Never Do |
| --- | --- | --- | --- | --- |
| **1. Invalid agent API key (`401`)** | Check `Authorization` header format, duplicate headers, key expiry/revocation, `API_KEY_PEPPER`, `AUTH_FAILURE_AGENT` logs. | Rotated/revoked key, typo, or wrong pepper. | Issue a new key via `app/cli.py` and revoke old key. | Never log raw keys or weaken `hmac.compare_digest`. |
| **2. JWT signature failure** | Check `kid`, `alg`, `iss`, `aud`, clock skew (`oidc_clock_skew_seconds=60`), IdP key rotation. | Wrong IdP key, expired/forged JWT, or disallowed `alg`. | Verify IdP config and wait for JWKS refresh cooldown. | Never accept `HS256` or skip `verify_signature`. |
| **3. Unknown JWKS `kid`** | Check `JWKSCache` cooldown/logs (`JWKS fetch failed`), IdP `/jwks` reachability, 128 KiB limit. | Key rotation during cooldown or IdP outage. | Confirm IdP health & valid RSA ≥ 2048 / EC P-256 keys. | Never remove cooldown (re-opens DoS vector). |
| **4. Redis outage** | Check `/ready` (`checks.redis`), Redis container, `REDIS_PASSWORD` rotation. | Container down or auth mismatch. | Restore Redis; rely on fail-closed protection on financial writes. | Never disable `RATE_LIMIT_ENABLED` in `production`. |
| **5. Malformed `Authorization` headers** | Inspect `extract_dual_auth_bearer_token()` / `_extract_bearer_token()` logs + `401`/`429`. | Client sends duplicate or control-char headers. | Fix client to send exactly one `Bearer <token>` header. | Never pick `headers[0]` blindly. |
| **6. Oversized HTTP request (`413`)** | Check `max_request_body_bytes` (`1 MiB`) and Nginx `client_max_body_size 1m`. | Huge payload or abuse. | Trim payload or reject oversized clients safely. | Never disable body limit before JSON parse. |
| **7. SSRF attempt via config URL** | Check `validate_outbound_url()` startup error (e.g., `169.254.169.254`, `file://`, userinfo). | Misconfigured env var or compromised config. | Restore valid HTTPS endpoint; audit config provenance. | Never disable metadata IP or redirect blocks. |
| **8. Secret in exception** | Check `JsonLogFormatter` / `RedactingTextFormatter` & `app/core/redaction.py`. | Exception embedded credential or unpatterned custom token. | Rotate exposed credential immediately; remove secret from exception message & extend pattern. | Never print raw `exc` strings to HTTP clients. |
| **9. Worker crash** | Check container logs, `STOPSIGNAL SIGTERM`, `background_jobs` expired leases, `reclaim_expired_leases()`. | OOM, deploy kill, or unhandled exit. | Restart worker; monitor reclaim metrics & reconcile `UNKNOWN` executions. | Never manually delete `RUNNING` jobs without checking execution state. |
| **10. Readiness failure (`/ready` `503`)** | Check `checks.database` vs. `checks.redis`, PG health, credentials, Alembic revision. | PostgreSQL down, pool full, or bad `DATABASE_URL`. | Restore DB connectivity/pool; keep pod out of rotation until `200`. | Never make `/ready` ignore PostgreSQL failure. |
| **11. Backup restore failure** | Inspect `pg_restore` stderr, PG major version match, dump corruption, free disk. | Truncated `.dump`, version mismatch, or missing perms. | Restore from prior verified backup; fix backup job & re-drill into temp DB. | Never run `pg_restore` directly over active prod DB. |

---

## J. Spoken Explanations & Glossary

### 2-Minute Explanation (Security & Production)
> "AgentGuard follows defense-in-depth with fail-closed defaults. Agent credentials use peppered HMAC-SHA256/512 verified in constant time; reviewer endpoints require OIDC/JWT in production with `RS256`/`ES256`, RSA ≥ 2048, EC P-256, and a single-flight 128 KiB-bounded JWKS cache mapped to 4-role RBAC. Distributed Redis Lua rate limiting fails closed on financial, approval, retry, and auth-failure scopes while keeping read-only diagnosis online. Pure ASGI middleware caps body sizes at 1 MiB before JSON parsing and enforces security headers. Outbound URLs pass structural validation blocking metadata/unspecified IPs and redirects, and centralized redaction covers logs, tracebacks, `stack_info`, OpenTelemetry spans, and exception messages. Both API and worker ship as multi-stage non-root Docker images (`UID 10001`) backed by 18 dedicated security test files and 708 passing backend tests. I'm also honest about gaps: no live production payment adapter yet, no OIDC-only dashboard UI yet, and no DNS-rebinding IP pinning yet."

### 5-Minute Deep-Dive Outline
1. **AuthN/AuthZ (1 min):** HMAC + pepper, OIDC/JWT/JWKS single-flight hardening, RBAC matrix.
2. **Edge, Rate Limiting & SSRF (1 min):** ASGI body/header middleware, fail-closed matrix, `validate_outbound_url()`, isolated OTLP opt-in.
3. **Secret Hygiene & Telemetry (1 min):** `SecretStr`, `redaction.py` (incl. `span_id` fix), formatters, public-API `RedactingSpanExporter`.
4. **Testing Pyramid (1 min):** Unit, live PG/Redis integration, 18 security files, subprocess fault injection, mock vs. live caveats.
5. **Production Topology & Honesty (1 min):** Non-root Dockerfiles, `edge` vs. `internal: true`, Nginx, `/health`/`/ready`/`/metrics`, explicit non-prod gaps.

### Compact Glossary
- **Constant-Time Compare (`hmac.compare_digest`):** Comparison taking uniform time regardless of matching prefix length.
- **Defense-in-Depth:** Layered independent controls so one failure does not collapse security.
- **Fail Closed / Fail Open:** Deny (`503`) vs. allow on dependency failure based on risk.
- **JWKS:** Public-key JSON document published by an OIDC IdP for JWT signature verification.
- **Pepper:** Server-side secret (`api_key_pepper`) mixed into HMAC hashes outside the database.
- **RBAC:** Role-Based Access Control mapping verified roles to server-side permissions.
- **SSRF:** Server-Side Request Forgery tricking a server into calling unintended internal/metadata URLs.

---

## Related Documentation

- [Project Architecture Interview Guide (Step 9G-1)](README.md)
- [Backend, FastAPI, SDK & Integration Guide (Step 9G-2)](backend-and-sdk.md)
- [Database Design, PostgreSQL & Redis Guide (Step 9G-3)](database-and-redis.md)
- [AI Agents, LangGraph & Middleware Guide (Step 9G-4)](ai-agents-and-langgraph.md)
- [Distributed Systems & Recovery Guide (Step 9G-5)](distributed-systems-and-recovery.md)
- [Security Architecture](../architecture/security-architecture.md)
- [Deployment Architecture](../architecture/deployment-architecture.md)
- [Production Deployment Guide](../production-deployment-guide.md)
