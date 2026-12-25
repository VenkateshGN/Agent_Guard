# Week 7 — Step 7E: Redis-Backed Distributed Rate Limiting

## 1. Architecture

New package: `app/core/rate_limit/`

| File | Responsibility |
| --- | --- |
| `lua/fixed_window.lua` | Single atomic Redis Lua script (`INCR` + conditional `EXPIRE` + TTL self-heal). |
| `exceptions.py` | `RateLimitDecision`, `RateLimitExceededError` (HTTP `429`), `RateLimitUnavailableError` (HTTP `503`). |
| `policies.py` | Centralized `RateLimitScope` policies, `FailMode` (`open` \| `closed`), and sensitive `payment.*` detection. |
| `redis_client.py` | Bounded pooled `redis.Redis` client (`redis://` and TLS `rediss://`), explicit connect/socket timeouts, `retry_on_timeout=False`. |
| `limiter.py` | `DistributedRateLimiter` using `EVALSHA` (auto-reloading on `NOSCRIPT`) and HMAC-SHA256 hashed keys. |
| `dependencies.py` | FastAPI helpers (`enforce_rate_limit`, `check_auth_failure_limit`, conservative `client_ip_identifier`). |

Redis is **never** used to store execution state, idempotency keys, approvals, or recovery decisions. PostgreSQL remains the sole source of truth and readiness (`/ready`).

## 2. Atomic Fixed-Window Lua Algorithm

Every quota check runs one atomic Redis Lua script (`KEYS[1]`, `ARGV[1]=limit`, `ARGV[2]=window_seconds`):
1. Validates positive integer `limit` and `window`.
2. Atomically calls `INCR KEYS[1]`.
3. Calls `EXPIRE KEYS[1] window` **only** when `current == 1` (eliminating non-atomic `INCR`/`EXPIRE` races).
4. Checks `TTL` and self-heals if `< 0`.
5. Returns `{allowed (0|1), current_count, ttl_seconds}`.

**Boundary behavior:** Standard fixed windows can allow up to `2×` burst across an exact window rollover boundary. Acceptable for Step 7E; sliding-window logs can be swapped later behind `DistributedRateLimiter` without changing callers.

## 3. Key Namespace & Hashing

- Format: `ag:rl:v1:<scope>:<hmac_sha256[:24]>`
- Secret: dedicated `RATE_LIMIT_KEY_SECRET` (≥ 32 chars) if configured, otherwise domain-separated `HMAC-SHA256(API_KEY_PEPPER, "agentguard-rate-limit-v1")`.
- Never stores raw API keys, JWTs, reviewer credentials, Authorization headers, or idempotency keys.
- Logs emit only a truncated 12-hex-char `identity_hash` (never full Redis keys).

## 4. Policies & Outage Failure Matrix

| Scope | Default | Window | Redis Outage Behavior | Rationale |
| --- | :---: | :---: | :---: | --- |
| `agent_submit` (non-financial) | `60` | `60s` | Configurable (`open` default) | Non-financial intake only |
| `agent_sensitive_submit` (`payment.*`) | `20` | `60s` | **Fail closed (`503`)** | Financial intake protection |
| `execution_execute` | `20` | `60s` | **Fail closed (`503`)** | Blocks unthrottled external side effects |
| `reviewer_approval` | `60` | `60s` | **Fail closed (`503`)** | Blocks unthrottled approval mutations & `RETRY` approvals |
| `reviewer_recovery_execute` | `20` | `60s` | **Fail closed (`503`)** | Blocks unthrottled `RETRY` recovery execution (and unknown decision IDs) |
| `reviewer_recovery` | `60` | `60s` | **Fail open** (warning log) | Keeps non-side-effecting recovery decisions (`RECONCILE`, `ESCALATE`, `NO_ACTION`, `deny`, `cancel`) usable |
| `reviewer_verify` | `20` | `60s` | **Fail open** (warning log) | Read-only provider outcome verification (lease-protected in `audit_events`, no financial writes) |
| `reconciliation` | `60` | `60s` | **Fail open** (warning log) | Keeps `UNKNOWN` reconciliation (`sweep-stale`, `reconcile-unknown`, `reconcile`, `RECONCILE` decision execute) available |
| `diagnosis_read` | `120` | `60s` | **Fail open** (warning log) | Keeps `UNKNOWN` diagnosis read-only investigation available |
| `dashboard_read` | `120` | `60s` | **Fail open** (warning log) | Read-only observability across 11 non-audit dashboard routes |
| `dashboard_audit_read` | `60` | `60s` | **Fail open** (warning log) | Read-only audit log observability (`/api/v1/dashboard/audit-events`) |
| `agent_read` | `120` | `60s` | **Fail open** (warning log) | Read-only agent status/identity queries |
| `auth_failure_agent` | `20` | `300s` | **Fail open** (warning log) | Preserves generic `401` agent auth failure contract during Redis outage |
| `auth_failure_reviewer` | `20` | `300s` | **Fail closed (`503`)** | Prevents brute-force reviewer credential guessing during Redis outage |

Authenticated quotas are charged **only after** identity verification and RBAC authorization. Failed authentication (legacy shared key, OIDC, and hybrid missing/malformed/ambiguous headers) uses separate IP-scoped buckets via bounded `request.client.host` (`<= 128` chars before HMAC-SHA256 hashing). Valid authentication never increments failed-auth counters.

## 4.1 Concurrency Model (Sync Redis)

All FastAPI route handlers (`APIRoute`) in AgentGuard are synchronous `def` functions executed in Starlette's worker threadpool, matching synchronous SQLAlchemy 2.0 and synchronous `redis==5.3.1`. Zero `async def` handlers call Redis directly on the asyncio event loop. An automated test enforces this invariant.

## 5. HTTP `429` Response & Headers

Exceeded limits return canonical HTTP `429` (`RATE_LIMIT_EXCEEDED`) with:
- `Retry-After`
- `X-RateLimit-Limit`
- `X-RateLimit-Remaining`
- `X-RateLimit-Reset`
- `X-Correlation-ID`

Rate-limit rejections before execution **never** create `Execution` records, never consume outbound idempotency keys, and are never recorded as Stripe provider failures.

## 6. Redis Deployment Hardening

`docker-compose.yml` supports optional `REDIS_PASSWORD` (`--requirepass` + authenticated health check via `REDISCLI_AUTH`). Leave unset for local dev; set strong password + `rediss://` TLS URL in staging/production.

## 7. Known Limitations & Decisions

- **Fixed-window boundary burst (accepted MVP limitation):** Standard fixed windows can permit up to approximately `2×` the configured limit across an exact window rollover boundary. Accepted for the MVP because all high-risk operations already carry strict authentication, RBAC, policy, risk, approval, and idempotency controls; sliding-window logs can be swapped behind `DistributedRateLimiter` later if operational telemetry justifies the added Redis memory cost.
- **Proxy IP trust:** Failed-auth IP buckets use direct `request.client.host` (bounded to `128` characters before HMAC hashing; zero trust of `X-Forwarded-For`, `X-Real-IP`, or `Forwarded`) until a trusted reverse proxy strips/rewrites forwarding headers.
- **Background scheduling:** Automated reconciliation scheduling begins in **Step 7F**.
