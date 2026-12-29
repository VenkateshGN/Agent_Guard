# AgentGuard — Production Deployment & Operations Guide

## 1. Architecture Overview

AgentGuard deploys as a modular monolith with four core runtime components:
- **API (`Dockerfile.api`)** — FastAPI + Uvicorn (sync threadpool matching sync SQLAlchemy 2.0 + sync Redis).
- **Worker (`Dockerfile.worker`)** — standalone PostgreSQL-backed durable scheduler (`python -m app.workers.main`).
- **PostgreSQL 16** — sole source of truth for identity, policies, actions, approvals, executions, recovery decisions, audit events, and durable background jobs.
- **Redis 7** — distributed rate limiting only (AOF optional; never used for durable execution or job state).
- **Reverse Proxy (`deploy/nginx/agentguard.conf`)** — TLS termination, security headers, trusted-proxy forwarding header rewriting, `/metrics` internal-only guard, and optional `oauth2-proxy` BFF/PKCE hook.

## 2. Deployment Topology

Use `docker-compose.prod.yml` (internal-only network for PostgreSQL and Redis — zero public DB/Redis ports):

```text
Internet ──TLS 443──► Nginx (edge) ──► API (edge + internal) ──► PostgreSQL 16 (internal)
                                              │
                                              └──► Redis 7 (internal, rate limiting only)
                                       Worker (internal) ──────► PostgreSQL 16 (internal)
```

```powershell
docker compose -f docker-compose.prod.yml --env-file C:\secrets\agentguard.prod.env up -d --build
```

## 3. Environment Variable Reference

See `.env.example` for full commented defaults. Required production variables:
- `APP_ENV=production`
- `DATABASE_URL`, `API_KEY_PEPPER` (≥ 32 chars)
- Optional DB timeout/pool tuning (defaults in `app/core/config.py`): `DATABASE_CONNECT_TIMEOUT_SECONDS=5`, `DATABASE_POOL_TIMEOUT=30`, `DATABASE_POOL_RECYCLE_SECONDS=1800`, `DATABASE_STATEMENT_TIMEOUT_MS=15000`, `DATABASE_LOCK_TIMEOUT_MS=5000`, `DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS=30000`. *(Alembic uses its own `NullPool` engine in `alembic/env.py`, unaffected by these timeouts. If deploying behind PgBouncer transaction pooling, configure PostgreSQL session timeouts via `ALTER ROLE ... SET` instead of startup `options`.)*
- `REDIS_URL` (`rediss://` TLS recommended, without embedded password), `REDIS_PASSWORD` (API env var)
- `REDIS_ACL_FILE`, `REDIS_PASSWORD_FILE` (external files mounted read-only as Docker Compose secrets into Redis; must match `REDIS_PASSWORD` on the API)
- `REVIEWER_AUTH_MODE=oidc`, `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL`
- `METRICS_ENABLED=true`, `METRICS_AUTH_TOKEN` (≥ 32 chars; required when enabled in prod)
- `CORS_ALLOWED_ORIGINS` (explicit JSON allowlist; wildcard `*` rejected with `CORS_ALLOW_CREDENTIALS=true`)
- `TRUSTED_PROXY_CIDRS` (defaults in `docker-compose.prod.yml` to the pinned Nginx edge IP `["172.28.0.10/32"]`; wildcard networks `*`, `0.0.0.0/0`, `::/0` are rejected; empty = ignore all forwarding headers). Uvicorn runs with `--no-proxy-headers` so `client_ip_identifier()` receives the real TCP peer and is the single authoritative `X-Forwarded-For` parser; TLS terminates at Nginx and the application does not consume `X-Forwarded-Proto`.
- `OTEL_ENABLED=true`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SAMPLE_RATIO` (`0.1` default), `OTEL_ALLOW_INSECURE_HTTP` (`false` default; set `true` only for internal trusted HTTP collectors — never affects OIDC or Stripe). `OTEL_CONSOLE_EXPORTER` is rejected in prod.
- `RATE_LIMIT_DEFAULT_SUBMIT_FAIL_MODE` (`open` default; set `closed` to fail closed on non-financial agent submits during Redis outage).
- `STRIPE_REFUND_ADAPTER_ENABLED=false` (Test Mode only in MVP; live `sk_live_`/`rk_live_` keys rejected at startup)

## 3b. Redis Secret File Setup & Rotation (PowerShell)

Production `docker-compose.prod.yml` never passes the Redis password on command-line arguments (`--requirepass`) or in the Redis container's environment. Instead, Redis mounts two external files via Compose `secrets:`:
- `REDIS_ACL_FILE` — Redis 7 ACL file containing only the SHA-256 hash (`user default on #<sha256> ~* &* +@all`).
- `REDIS_PASSWORD_FILE` — raw password file read by the authenticated `redis-cli` healthcheck via `REDISCLI_AUTH`.

**Critical:** `REDIS_ACL_FILE`, `REDIS_PASSWORD_FILE`, and the API's `REDIS_PASSWORD` env var **must all represent the exact same password**. Never store these files inside the repository.

```powershell
# 1. Create external secrets directory outside the repository
New-Item -ItemType Directory -Force -Path C:\secrets | Out-Null

# 2. Generate a strong password (or read it interactively; do not echo or commit it)
$pw = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
$pwText = [Convert]::ToBase64String($pw)

# 3. Compute UTF-8 SHA-256 hex digest (do NOT double-hash an existing ACL value)
$sha = [System.Security.Cryptography.SHA256]::Create()
$hashHex = ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($pwText)))).Replace('-', '').ToLowerInvariant()
$sha.Dispose()

# 4. Write ACL file and raw password file (UTF-8 without BOM, no trailing CRLF)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText('C:\secrets\agentguard-redis.acl', "user default on #$hashHex ~* &* +@all`n", $utf8NoBom)
[System.IO.File]::WriteAllText('C:\secrets\agentguard-redis.pass', $pwText, $utf8NoBom)

# 5. Restrict file permissions to the current user / service account (Windows)
icacls C:\secrets\agentguard-redis.acl /inheritance:r /grant:r "$($env:USERNAME):(R)"
icacls C:\secrets\agentguard-redis.pass /inheritance:r /grant:r "$($env:USERNAME):(R)"
```

On **Linux hosts**, set ownership so the container's `redis` user (`uid=999`, `gid=1000`, dropped automatically by `redis:7-alpine`'s entrypoint) can read the ACL file without making it world-readable:

```bash
chown 999:1000 /etc/agentguard/redis.acl && chmod 0400 /etc/agentguard/redis.acl
chown 999:1000 /etc/agentguard/redis.pass && chmod 0400 /etc/agentguard/redis.pass
```

Add `REDIS_ACL_FILE`, `REDIS_PASSWORD_FILE`, and matching `REDIS_PASSWORD` to `C:\secrets\agentguard.prod.env`, then deploy with `docker compose -f docker-compose.prod.yml --env-file C:\secrets\agentguard.prod.env up -d --build`.

**Password rotation:** Generate a new password/hash, update `REDIS_ACL_FILE`, `REDIS_PASSWORD_FILE`, and `REDIS_PASSWORD` together, then recreate `redis` and `api` (`up -d --force-recreate redis api`). `app/core/rate_limit/redis_client.py` automatically rebuilds its connection pool when the password fingerprint changes. (During a brief cutover mismatch, fail-closed financial/approval routes return `503` while DB-backed diagnosis/reconciliation stay up.)

## 4. OIDC Browser Authentication (BFF / PKCE Integration Contract)

Backend JWT verification and RBAC are implemented in `app/core/oidc.py` and `app/core/rbac.py`. The React dashboard currently stores legacy reviewer credentials strictly in memory (zero `localStorage`, `sessionStorage`, or URL token storage).

For production browser sessions, place **`oauth2-proxy`** (or an equivalent maintained BFF proxy) in front of the dashboard & API inside Nginx:
1. Executes OAuth 2.0 Authorization Code Flow with **PKCE (`S256`)**, validating `state` and `nonce`.
2. Stores OAuth access/refresh tokens exclusively on the server side.
3. Issues `Secure; HttpOnly; SameSite=Lax` session cookies on the same origin.
4. Enforces CSRF token header (`X-CSRF-Token`) on state-changing requests.
5. Injects verified `Authorization: Bearer <jwt>` upstream to AgentGuard API; AgentGuard validates issuer, audience, expiry, signature, and maps `roles` claim to server-side RBAC permissions using verified JWT `sub` as `reviewer_id`.

## 5. Logging, Redaction, Metrics & Distributed Tracing

- **Logging (`app/core/logging.py`):** JSON logs in `staging`/`production` with `timestamp`, `level`, `service`, `environment`, `logger`, `correlation_id`, `trace_id`, `span_id`, `message`, `extra`, and `exception`.
- **Redaction (`app/core/redaction.py`):** Shared defense-in-depth filter redacting `ag_`, `sk_`/`rk_`, `whsec_`, `Bearer`/`Basic`, JWTs, PostgreSQL/Redis URLs, and sensitive keys (`authorization`, `api_key`, `password`, `token`, `cookie`, `idempotency`, card fields). *Limitation:* regex/key redaction cannot catch every arbitrary secret format; callers must avoid passing raw credentials/payloads into logs or spans.
- **Metrics (`app/core/metrics.py`):** Prometheus registry exposed via bearer-token-protected `GET /metrics` (`404` when disabled, `401` on invalid bearer token; blocked at Nginx edge). Low-cardinality labels only — never IDs, tokens, or idempotency keys.
- **Worker metrics (`app/workers/metrics_server.py`):** Because API and worker run as separate processes with independent Python registries, each worker replica exposes its own bearer-token-protected `GET /metrics` endpoint (`WORKER_METRICS_ENABLED=true`, port `9101`, bound to the internal-only Docker network — never exposed publicly). Each poll cycle refreshes PostgreSQL-backed `agentguard_worker_jobs_by_status{status=...}` gauges alongside per-replica `agentguard_worker_heartbeat_unix_seconds` and job counters. Configure Prometheus with one target per API/worker replica (standard pull model with `instance` labels — replicas never overwrite one another).
- **Tracing (`app/core/telemetry.py`):** OpenTelemetry OTLP HTTP exporter wrapped in `RedactingSpanExporter` (public `ReadableSpan` / `Event` / `Status` API — zero private SDK internals accessed), `ParentBased(TraceIdRatioBased)`, W3C `traceparent` extraction/injection, parameter-free SQLAlchemy query spans, and worker job spans. Redacts span attributes, nested values, exception event attributes, and status descriptions before export. Exporter failures never block requests, execution, verification, or reconciliation (dropped spans only).

## 6. Health, Readiness & Worker Health

- `GET /health` — liveness probe (always `200` if process responds; independent of DB/Redis). Kept as `api`'s Docker `HEALTHCHECK` so Nginx waits for Uvicorn to listen (`depends_on: api: condition: service_healthy`) without tying container liveness to transient DB blips.
- `GET /ready` — readiness probe (`200` when PostgreSQL `SELECT 1` succeeds; `503` when DB unavailable). Reports advisory `redis` status without failing readiness during Redis outages so diagnosis/reconciliation remain reachable. Use `/ready` for external load-balancer traffic routing.
- **Nginx health:** `deploy/nginx/agentguard.conf` exposes a loopback-only `http://127.0.0.1:8080/nginx-health` endpoint (never published or reachable from other containers) probed by Nginx's container `healthcheck`.
- **Worker health:** `Dockerfile.worker` executes `python -c "from app.db.session import check_database_connection; ..."` plus structured heartbeat logs and `agentguard_worker_heartbeat_unix_seconds` / `agentguard_worker_jobs_by_status` Prometheus metrics.

### 6b. Graceful Shutdown, Resource Limits & Log Rotation (`docker-compose.prod.yml`)

- **Shutdown grace periods:**
  - `WORKER_STOP_GRACE_PERIOD` (default `45s`) is an **operational default**, not a guarantee that every in-flight job completes before `SIGKILL`.
  - **Operator baseline:** `WORKER_STOP_GRACE_PERIOD >= RECONCILIATION_TIMEOUT_SECONDS + 30s`. PostgreSQL database timeouts are active by default (`connect_timeout`: `5s`, `statement_timeout`: `15s`, `lock_timeout`: `5s`, `idle_in_transaction_session_timeout`: `30s`), though these are database-side bounds only and do **not** bound external DNS resolution or slow-trickle HTTP responses. Any job killed by `SIGKILL` is safely reclaimed by `WORKER_MAINTENANCE` via lease expiry and `claim_generation` fencing (burning 1 attempt).
  - `API_STOP_GRACE_PERIOD` (default `20s`) allows in-flight requests and teardown hooks to finish cleanly.
  - The worker's signal handler only records the signal and sets the stop event; shutdown logging occurs afterward in normal execution flow to avoid signal-context logging hazards.
- **Standalone Compose resource defaults (all env-overridable):** `postgres` (`1g` / `1.0` CPU), `redis` (`256m` / `0.5` CPU), `api` (`512m` / `1.0` CPU), `worker` (`512m` / `1.0` CPU), `nginx` (`128m` / `0.5` CPU) via `*_MEM_LIMIT` and `*_CPUS`.
- **Container runtime hardening (`PH-07`):** All five services enforce `no-new-privileges:true`; `api` and `worker` run non-root (`UID 10001`) with `cap_drop: [ALL]` and `read_only: true` + `tmpfs: [/tmp]`; `nginx` runs with `cap_drop: [ALL]`, minimal `cap_add: [CHOWN, SETGID, SETUID, NET_BIND_SERVICE]`, and `read_only: true` + `tmpfs: [/var/cache/nginx, /var/run, /tmp]`.
- **Log rotation:** All five services use `json-file` with `max-size: ${LOG_MAX_SIZE:-10m}` and `max-file: "${LOG_MAX_FILE:-5}"`.
- **Known deferred external/security items:** base-image SHA-256 digest pinning (`PH-16`), managed backup/restore automation (`PH-19`), intentional Redis fail-open read/diagnosis scopes (`PH-20`), fetch-time DNS resolution / IP pinning for operator-configured outbound URLs (`PH-21` — structural URL checks, HTTPS enforcement, metadata/link-local blocking, and `follow_redirects=False` on OIDC/Stripe remain active), live payment adapter integration, external IdP deployment, and managed PostgreSQL/Redis provisioning.

## 7. PostgreSQL Backup & Restore Workflow (PowerShell)

**Proposed operational targets** *(targets, not guarantees)*: RPO `<= 15 minutes` (requires WAL archiving for PITR), RTO `<= 30 minutes`.
Encrypt backups at rest (e.g., KMS/age/GPG) and restrict access to backup administrators only; retain daily backups 30 days and monthly snapshots 12 months. Never commit `.dump` files or include `.env`.

Repeatable custom-format backup and isolated restore test:

```powershell
# 1. Create custom-format logical backup (no credentials printed)
docker exec agentguard-postgres pg_dump -U agentguard -d agentguard -Fc -f /tmp/agentguard_backup.dump

# 2. Restore into a separate temporary database (never overwrite active DB)
docker exec agentguard-postgres createdb -U agentguard agentguard_restore_test
docker exec agentguard-postgres pg_restore -U agentguard -d agentguard_restore_test --no-owner --no-privileges /tmp/agentguard_backup.dump

# 3. Verify schema & Alembic revision
docker exec agentguard-postgres psql -U agentguard -d agentguard_restore_test -c "\dt" -c "SELECT version_num FROM alembic_version;"

# 4. Clean up temporary database and backup file
docker exec agentguard-postgres dropdb -U agentguard agentguard_restore_test
docker exec agentguard-postgres rm -f /tmp/agentguard_backup.dump
```

## 8. Redis Outage & Worker Recovery

- **Redis outage:** Financial/execution writes (`agent_sensitive_submit`, `execution_execute`, `reviewer_approval`, `reviewer_recovery_execute`, `auth_failure_reviewer`) fail **closed (`503`)**. Investigation/resolution (`reconciliation`, `diagnosis_read`, `reviewer_verify`, `reviewer_recovery`, dashboard reads) remain **open**.
- **Worker recovery:** Multiple workers claim safely via `FOR UPDATE SKIP LOCKED`. Crashed worker leases expire and are reclaimed by `WORKER_MAINTENANCE` with bumped `claim_generation`, fencing out stale workers. Exhausted/poison jobs move to `DEAD_LETTERED` without marking unresolved `Execution` rows `FAILED`.

## 9. Rollback, Monitoring & Production Checklist

- **Rollback:** Revert to previous pinned container image tag; apply Alembic downgrade only when safe (migrations `c4d9e8f1a2b3` and `d7f2a9c4b1e8` guard against dropping active data).
- **Recommended alerts:** `agentguard_dependency_up{dependency="postgresql"} == 0`, Redis down > 2m, `UNKNOWN` execution count growing, `background_jobs` `DEAD_LETTERED > 0`, worker heartbeat age > `2 × lease_duration`, elevated `401`/`429`/`503` rates.
- **Checklist:** TLS certs mounted · `REVIEWER_AUTH_MODE=oidc` · `METRICS_AUTH_TOKEN` set · `TRUSTED_PROXY_CIDRS` pinned · `CORS_ALLOWED_ORIGINS` explicit · `REDIS_PASSWORD` + `rediss://` enabled · backup/restore drill passed · Stripe live keys banned · non-root container UID `10001` verified.
