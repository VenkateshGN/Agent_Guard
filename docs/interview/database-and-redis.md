# AgentGuard — Database Design, PostgreSQL & Redis Interview Guide

Source-verified data-architecture interview reference for **AgentGuard** (`week9-security-hardening`, commit `2a53953`). Every table, column, constraint, index, migration, and Lua script below was verified directly against `app/db/`, `alembic/versions/`, `app/core/rate_limit/`, and `docs/production-deployment-guide.md`.

---

## A. PostgreSQL Fundamentals in AgentGuard

- **Why PostgreSQL 16?** AgentGuard governs financial and sensitive side effects where state transitions, approvals, executions, recovery decisions, and audit history must stay mutually consistent. PostgreSQL provides ACID transactions, row-level locking (`SELECT ... FOR UPDATE`), `FOR UPDATE SKIP LOCKED` queuing, partial unique indexes, CHECK constraints, and JSONB indexing in one durable store—avoiding premature distributed sagas or a separate message broker.
- **UUIDs, `VARCHAR + CHECK` enums, and JSONB:**
  - `UUIDPrimaryKeyMixin` (`app/db/base.py`) gives every row a `Uuid(as_uuid=True)` primary key (`uuid4`), avoiding enumerable sequential IDs and simplifying cross-service correlation.
  - `enum_check_constraint()` (`app/db/base.py`) uses `VARCHAR` + database `CHECK` constraints (e.g., `ck_executions_status_valid`) instead of rigid native PostgreSQL `ENUM` types, making state evolution safer during Alembic migrations.
  - `JSONB` stores flexible structured payloads/snapshots (`action_requests.requested_payload`, `context`, `policy_snapshot`; `policies.rules` with a **GIN index** `ix_policies_rules_gin`; `audit_events.event_data`; `executions.result`/`error`).
  - `NAMING_CONVENTION` (`app/db/base.py`) enforces deterministic `pk_`/`fk_`/`uq_`/`ck_`/`ix_` names for reliable Alembic autogenerate and downgrades.
- **ACID transactions & isolation:** Uses PostgreSQL's default `READ COMMITTED` isolation paired with explicit row-level locks (`SELECT ... FOR UPDATE`) in canonical lock order (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) to prevent deadlocks and concurrent state races.
- **Why external API calls happen outside DB transactions:** `ExecutionService` commits Phase 1 (`EXECUTING` / `STARTED`) and releases locks *before* invoking the external adapter in Phase 2 (`SubprocessExecutionRunner`). Holding transactions across slow/hung network calls would exhaust `database_pool_size` (default `5`, `max_overflow=10`), inflate lock waits, and block concurrent cancellation or reconciliation.
- **SQLAlchemy integration (`app/db/session.py`):** Synchronous SQLAlchemy 2.0 `create_engine()` (`pool_pre_ping=True`, `pool_timeout=30`) + `sessionmaker(autoflush=False, autocommit=False, expire_on_commit=False)`. `get_db()` yields one session per HTTP request and rolls back on unhandled exceptions.

---

## B. All 12 Application ORM Tables (`app/db/models/`)

| Table | Purpose | Key Foreign Keys & Constraints / Indexes |
| --- | --- | --- |
| **`agents`** | Registered AI agent identities (`name`, `environment`, `status`, `metadata`) | `uq_agents_name`; checks on `status`, `environment`; `ix_agents_status_environment`. |
| **`agent_api_keys`** | Peppered HMAC-SHA256/512 API key hashes (`key_prefix`, `key_hash`, `hash_algorithm`, `expires_at`, `revoked_at`, `last_used_at`) | `agent_id -> agents.id`; `uq_agent_api_keys_key_hash`; prefix/hash min-length & timestamp checks; `ix_agent_api_keys_key_prefix`, `ix_agent_api_keys_agent_id_revoked_at`. |
| **`policies`** | Versioned deterministic policy definitions (`name`, `version`, `action_type`, `effect`, `priority`, `status`, `rules` JSONB) | `uq_policies_name_version`; checks on `status`, `effect`, `priority >= 0`, `version >= 1`; GIN `ix_policies_rules_gin`, `ix_policies_status_action_type_priority`. |
| **`agent_permissions`** | Explicit binding granting an `Agent` access to a `Policy` (`is_active`, `granted_by`) | `agent_id -> agents.id`, `policy_id -> policies.id`; `uq_agent_permissions_agent_policy`. |
| **`action_requests`** | Logical agent-submitted action (`action_type`, `requested_payload`, `context`, `idempotency_key`, `status`, `policy_snapshot`, `correlation_id`) | `agent_id -> agents.id`; **`uq_action_requests_agent_idempotency`**; `ix_action_requests_agent_status_created`, `ix_action_requests_correlation_id`. |
| **`risk_assessments`** | Immutable historical risk evaluations (`risk_score` 0–100, `risk_level`, `factors`, `evaluated_policy_version`) | `action_id -> action_requests.id`; checks on score `0..100` & level; `ix_risk_assessments_action_created`. |
| **`approvals`** | Human approval requests (`status`, `requested_at`, `decided_at`, `expires_at`, `approver_id`, `reason`) | `action_id -> action_requests.id` (`RESTRICT`); **partial unique `uq_approvals_one_pending_per_action`** (`WHERE status = 'PENDING'`). |
| **`executions`** | Single **logical** execution per action (`status`, internal `idempotency_key`, `external_reference`, `started_at`, `completed_at`, `verified_at`, `result`, `error`) | `action_id -> action_requests.id` (`RESTRICT`); **`uq_executions_action_id`**, **`uq_executions_idempotency_key`**; timestamp checks; `ix_executions_status_created_at`, `ix_executions_external_reference`, `ix_executions_verified_at`. |
| **`execution_attempts`** | Immutable record of each **individual** provider call (`attempt_number`, `status`, `started_at`, `completed_at`, `request_metadata`, `response_metadata`, `error_type`, `error_message`, `external_reference`) | `execution_id -> executions.id`; `uq_execution_attempts_execution_attempt_number`, composite `uq_execution_attempts_execution_id_id` (enforces cross-table integrity for `recovery_decisions`). |
| **`recovery_decisions`** | Governed recovery proposals (`recovery_action`, `status`, `reason`, `details`, `decided_by`, `decided_at`) | `execution_id -> executions.id` (`RESTRICT`), **composite FK `(execution_id, execution_attempt_id) -> execution_attempts(execution_id, id)`** (`RESTRICT`); **partial unique `uq_recovery_decisions_one_active_per_execution`** (`WHERE status IN ('PENDING', 'APPROVED')`). |
| **`background_jobs`** | Durable PostgreSQL worker queue (`job_type`, `status`, `dedup_key`, `scheduled_at`, `next_attempt_at`, `claimed_by`, `claimed_at`, `lease_expires_at`, `claim_generation`, `attempt_count`, `max_attempts`, `last_error_code`, `last_error_summary`) | Optional `SET NULL` FKs to `executions`, `action_requests`, `recovery_decisions`; **partial unique `uq_background_jobs_active_dedup_key`** (`WHERE status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')`); `ix_background_jobs_status_next_attempt`, `ix_background_jobs_status_lease_expires`. |
| **`audit_events`** | Chronological operational & compliance log (`action_id`, `execution_id`, `agent_id`, `event_type`, `actor_type`, `actor_id`, `description`, `event_data`, `correlation_id`) | Nullable `SET NULL` FKs to `action_requests`, `executions`, `agents`; indexes on `action_id`, `execution_id`, `agent_id`, `correlation_id`, `event_type`, `created_at`. |

**Key record distinction:** One `action_requests` row → at most one `executions` row (`uq_executions_action_id`) → one or more `execution_attempts` rows (`attempt_number = 1, 2, ...`). Reconciliation attempts are **not** stored as `execution_attempts` rows; they are tracked as `audit_events` (`execution.reconciliation_*`) linked to the reconciled attempt so retry counts and provider calls are never conflated.

---

## C. Idempotency & Data Consistency

AgentGuard enforces three distinct idempotency layers:

1. **Agent submission idempotency (`action_requests`):** Caller passes `Idempotency-Key` header to `POST /api/v1/actions`. Enforced per agent by `uq_action_requests_agent_idempotency`.
   - **Same key + same canonical payload** (`canonical_request_fingerprint()` / `action_matches_request()` in `app/modules/gateway/service.py`): returns `200 OK` + `Idempotent-Replay: true` with the original `correlation_id`.
   - **Same key + different payload:** raises `IdempotencyConflictError` (`409 IDEMPOTENCY_KEY_CONFLICT`).
   - **Concurrent duplicate submissions:** `IntegrityError` caught via `_is_idempotency_unique_violation()`, rolls back cleanly, re-reads the winning row, and resolves replay vs. conflict deterministically.
2. **Execution-level idempotency (`executions`):** `uq_executions_action_id` ensures one logical `Execution` per action. `executions.idempotency_key` (`ag_exec_...`) is generated once (`uq_executions_idempotency_key`) and never returned to external callers.
3. **Provider-level idempotency:** `StripeRefundTestAdapter` sends `executions.idempotency_key` as Stripe's `Idempotency-Key` header across attempts of the same logical execution.

**Honest distributed-systems guarantee:** AgentGuard **cannot** guarantee universal "exactly-once" execution across arbitrary external providers (for example, a provider that drops support for idempotency keys or crashes before persisting them). Instead, AgentGuard combines layered idempotency, isolated hard timeouts, fail-closed `UNKNOWN` handling, and reconciliation-before-retry to minimize duplicate side effects and escalate ambiguity safely.

---

## D. Execution, Recovery & Worker Persistence

- **States:** `ActionState` tracks governance (`RECEIVED` → `AWAITING_APPROVAL` → `APPROVED` → `EXECUTING` → `COMPLETED` / `FAILED` / `ESCALATED` / `REJECTED`). `ExecutionState` tracks logical side effects (`CREATED`, `EXECUTING`, `SUCCEEDED`, `FAILED`, `UNKNOWN`, `RECONCILING`, `RECOVERY_PENDING`, `ESCALATED`—deliberately **no** `TIMEOUT` state). `ExecutionAttemptStatus` records each outbound call (`STARTED`, `SUCCEEDED`, `FAILED`, `TIMEOUT`, `UNKNOWN`).
- **Storing ambiguous outcomes:** `TIMEOUT` / `UNKNOWN` / malformed adapter results and `StaleAttemptDetector` sweeps set `ExecutionAttempt.status = TIMEOUT` or `UNKNOWN` (with `completed_at` populated), while keeping `Execution.status = UNKNOWN`, `Execution.completed_at = NULL`, and `ActionRequest.status = EXECUTING`.
- **Reconciliation jobs & leases (`app/workers/job_claim.py`, `lease.py`):**
  - `DurableScheduler` enqueues deduplicated jobs (`uq_background_jobs_active_dedup_key`).
  - Workers claim rows with `SELECT ... FOR UPDATE SKIP LOCKED`, increment `claim_generation`, and set `claimed_by`, `claimed_at`, and `lease_expires_at`.
  - `LeaseHeartbeat` renews active leases periodically, bounded by `worker_max_job_lifetime_seconds` (so a hung in-process job cannot renew forever).
  - **Fencing stale workers:** `complete_job()`, `retry_job()`, and lease renewals match `WHERE claimed_by = :owner AND claim_generation = :gen`. If a lease expired and another worker reclaimed the job (incrementing `claim_generation`), the stale worker's update matches `0` rows and cannot overwrite the newer owner's result.
- **No blind refund retries:** `RecoveryPolicyEvaluator` requires authoritative zero-side-effect confirmation (`FAILED` with `supports_retry_after_failed = True`) or **attempt-scoped** authoritative `ABSENT` reconciliation (`supports_authoritative_absence = True` and `supports_retry_after_absent = True`). `StripeRefundTestAdapter` sets both absence flags to `False`, so unknown-reference timeouts stay `UNKNOWN` and escalate after `reconciliation_max_attempts`.

---

## E. Audit & History (`audit_events`)

- **Purpose:** Chronological event log spanning `AGENT`, `POLICY_ENGINE`, `SYSTEM`, `HUMAN`, and `RECOVERY_ENGINE` actors across intake, evaluation, approval, execution, verification, reconciliation, recovery, and worker maintenance.
- **Append-only behavior (honest limitation):** `AuditRepository` (`app/modules/audit/repository.py`) exposes **only** `append()` and read methods (`list_for_action_and_agent`, etc.). **However, there are currently NO PostgreSQL `BEFORE UPDATE OR DELETE` immutability triggers** on `audit_events`, `execution_attempts`, or non-`DRAFT` `policies` (tracked as deferred item `L-01`). Immutability is enforced at the application/repository layer today.
- **Traceability & redaction:** Every event stores `correlation_id` (indexed). Raw API keys, Authorization headers, internal `executions.idempotency_key`, and raw provider error bodies are omitted; read-side dashboard APIs project `event_data` through `_ALLOWED_AUDIT_KEYS` and `redact_string()` (`app/modules/dashboard/filters.py`).

---

## F. Redis Architecture (`app/core/rate_limit/`)

- **Why Redis alongside PostgreSQL?** PostgreSQL is optimized for durable ACID state, whereas rate limiting executes on every HTTP request across multiple API workers with tiny, ephemeral counters. Redis 7 keeps hot rate-limit counters off PostgreSQL tables and out of WAL/vacuum churn.
- **Key structure (`limiter.py`):** `ag:rl:v1:<scope>:<hmac_sha256[:24]>`, keyed with `derive_rate_limit_key_secret()` (`rate_limit_key_secret`, or HMAC-derived from `api_key_pepper`). Zero raw API keys, JWTs, or IPs are stored in Redis keys.
- **Atomic fixed-window Lua script (`lua/fixed_window.lua`):**
  1. Validates positive integer `limit` and `window`.
  2. Executes `INCR KEYS[1]`.
  3. On `current == 1`, sets `EXPIRE KEYS[1] window`.
  4. Reads `TTL KEYS[1]`; if `ttl < 0` (defensive self-heal against a missing TTL), re-applies `EXPIRE`.
  5. Returns `{allowed (0|1), current_count, ttl_seconds}` atomically in **one round-trip**.
  - `DistributedRateLimiter._eval_atomic()` caches the script SHA (`EVALSHA`) and transparently reloads on `NoScriptError`.
- **Fail-open vs. fail-closed (`policies.py`):**
  - **Fail closed (`503`):** `AGENT_SENSITIVE_SUBMIT` (`payment`, `billing`, `refund`, `payout`, `invoice`), `EXECUTION_EXECUTE`, `REVIEWER_APPROVAL`, `REVIEWER_RECOVERY_EXECUTE`, `AUTH_FAILURE_REVIEWER`, and `AUTH_FAILURE_AGENT` in `production`.
  - **Fail open:** `AGENT_READ`, `RECONCILIATION`, `DIAGNOSIS_READ`, `REVIEWER_VERIFY`, `REVIEWER_RECOVERY`, `DASHBOARD_READ`, `DASHBOARD_AUDIT_READ`.
- **Connection pool & rotation (`redis_client.py`):** Pooled `redis.Redis.from_url()` using `settings.redis_url.get_secret_value()` (`SecretStr`), bounded `socket_connect_timeout`/`socket_timeout`, `retry_on_timeout=False`, and `health_check_interval=30`. Cache key includes a **SHA-256 fingerprint of `redis_password`**, so rotating credentials rebuilds the pool safely.
- **PostgreSQL remains source of truth:** Losing Redis never loses approvals, executions, recovery decisions, or audit events, and `/ready` reports Redis as advisory only.

---

## G. Alembic & Database Operations

- **Migration history (5 revisions, head `d7f2a9c4b1e8`):**
  1. `fb770b6b9edb` — Identity & policy tables (`agents`, `agent_api_keys`, `policies`, `agent_permissions`).
  2. `847199fa0996` — Core action, execution, recovery & audit tables.
  3. `ff0546ee56fe` — Hardened `recovery_decisions` ↔ `execution_attempts` composite FK.
  4. `c4d9e8f1a2b3` — Week 5 `recovery_decisions` extension (`NO_ACTION`, `decided_by`, `decided_at`, active partial unique index).
  5. `d7f2a9c4b1e8` — `background_jobs` table (Week 7 Step 7F, current head).
- **Commands:** `uv run alembic upgrade head` (apply), `uv run alembic current` (verify), `uv run alembic revision --autogenerate -m "..."` (create).
- **Schema testing:** Dedicated PostgreSQL integration tests verify migration `0004` (`test_recovery_decision_migration_0004.py`), partial unique indexes, CHECK constraints, FK `RESTRICT` rules, and `SKIP LOCKED` concurrency.
- **Backup & restore (`docs/production-deployment-guide.md`):** Logical custom-format `pg_dump -Fc` and isolated test restore via `pg_restore` into a temporary DB, verifying `\dt` and `alembic_version`. Proposed RPO `<= 15 min` (requires WAL archiving for PITR, not bundled in Compose) / RTO `<= 30 min`.
- **Why zero migrations in Week 9 hardening?** Phases 1–3C fixed recovery scoping, rate limiting, URL/redaction hardening, and SQL `CASE` per-adapter staleness cutoffs using existing JSONB/audit/column structures—avoiding risky schema churn.

---

## H. 25 Technical Interview Q&As

1. **PostgreSQL vs. MongoDB?** Financial governance needs multi-table ACID transactions, strict foreign keys, partial unique indexes, and `SKIP LOCKED` job queues. PostgreSQL gives all of those natively while still supporting flexible JSONB with GIN indexing.
2. **JSONB vs. relational columns?** Queryable, constrained lifecycle state (`status`, `agent_id`, `idempotency_key`, timestamps, FKs) lives in typed relational columns; extensible payloads/rules/metadata (`requested_payload`, `rules`, `event_data`) live in JSONB.
3. **What is ACID?** Atomicity (all-or-nothing commit), Consistency (constraints/FKs/CHECKs satisfied), Isolation (concurrent transactions don't corrupt each other), Durability (committed data survives crashes via WAL).
4. **What isolation level does PostgreSQL use?** Default is `READ COMMITTED`; AgentGuard layers explicit `SELECT ... FOR UPDATE` row locks in canonical order for critical state transitions instead of relying on broad `SERIALIZABLE` retries.
5. **How do indexes help performance?** Composite indexes (`ix_action_requests_agent_status_created`, `ix_background_jobs_status_next_attempt`, `ix_executions_status_created_at`) avoid full table scans on hot list/claim queries; GIN indexes accelerate JSONB containment queries on `policies.rules`.
6. **Why foreign keys with `RESTRICT` vs. `SET NULL`?** Governance records (`approvals`, `executions`, `recovery_decisions`) use `RESTRICT` so parent actions/executions can't vanish silently; `audit_events` and `background_jobs` use `SET NULL` to retain operational history if referenced records are removed.
7. **What is a SQLAlchemy session?** A unit-of-work coordinating identity map, change tracking, transaction scope, and connection checkout from the pool (`get_db()` yields one session per request).
8. **Why short transactions?** Long transactions hold row locks and pool connections, causing deadlocks, pool exhaustion, and delayed lease reclamation. AgentGuard never wraps outbound HTTP calls in DB transactions.
9. **How does connection pooling work?** `create_engine(pool_size=5, max_overflow=10, pool_timeout=30, pool_pre_ping=True)` reuses TCP/TLS PostgreSQL connections across requests while detecting dropped connections before use.
10. **How does idempotency protect retries?** Caller `Idempotency-Key` deduplicates submissions (`uq_action_requests_agent_idempotency`); internal `executions.idempotency_key` deduplicates provider calls across retry attempts.
11. **How are race conditions prevented?** Unique/partial-unique constraints (`uq_approvals_one_pending_per_action`, `uq_recovery_decisions_one_active_per_execution`), canonical lock ordering, `SKIP LOCKED`, and `claim_generation` fencing.
12. **What do unique constraints guarantee?** Database-enforced uniqueness even under concurrent inserts across multiple API instances—eliminating check-then-insert TOCTOU bugs.
13. **Why `UNKNOWN` instead of `FAILED`?** A timeout or crash cannot prove zero provider side effects; `UNKNOWN` prevents accidental duplicate refunds until reconciliation proves what occurred.
14. **Can you guarantee exactly-once delivery?** No—not across arbitrary external HTTP systems without distributed two-phase commit. AgentGuard achieves at-most-once best effort plus safe reconciliation/escalation.
15. **How does reconciliation work?** Read-only lookup by known `external_reference` (`GET /v1/refunds/{id}`), bounded by backoff and `reconciliation_max_attempts`, resolving to `SUCCEEDED`, `FAILED`, or escalating `INDETERMINATE` outcomes.
16. **How do leases and fencing work?** Workers claim jobs with `lease_expires_at` and incremented `claim_generation`; expired leases are reclaimed safely while stale workers fail conditional writes matching the old generation.
17. **Is audit history immutable in PostgreSQL today?** Only at the application layer (`AuditRepository` is append-only). DB-level `BEFORE UPDATE OR DELETE` triggers remain a deferred defense-in-depth item (`L-01`).
18. **Redis vs. PostgreSQL roles?** Redis handles ephemeral, hot, atomic rate-limit counters; PostgreSQL stores all durable domain, job, and audit state.
19. **Why a Lua script in Redis?** Redis runs Lua scripts atomically on a single thread—combining `INCR`, `EXPIRE`, and `TTL` prevents race conditions where a key could increment without an expiration set.
20. **Why TTL on rate-limit keys?** Bounds memory growth automatically and resets fixed windows without background cleanup jobs.
21. **How does fixed-window rate limiting behave at boundaries?** Simple and fast (O(1) memory/CPU), though bursts can occur straddling window edges (acceptable tradeoff for AgentGuard vs. sliding-window logs).
22. **What happens during a Redis outage?** Financial/approval/retry/reviewer-auth-failure scopes (and prod `AUTH_FAILURE_AGENT`) return `503` (fail closed); read-only diagnosis, reconciliation, and dashboard stay available (fail open).
23. **Why Alembic?** Tracks deterministic, reversible DDL history in Git so schema drift is prevented across environments.
24. **How do you validate backups?** Run `pg_dump -Fc` and restore into an *isolated* temporary database with `pg_restore`, checking `\dt` and `alembic_version` (never restoring over the active DB).
25. **How do you test PostgreSQL and Redis?** Run live integration suites against Docker PostgreSQL 16 and Redis 7 (`test_phase3a_reliability_db.py`, `test_worker_db.py`, `test_rate_limit_redis.py`, `test_recovery_lifecycle_races.py`, `test_recovery_decision_migration_0004.py`), then verify all 12 tables and `ag:*` Redis keys are empty.

---

## I. 10 Practical Debugging Scenarios

| Scenario | Investigation Steps | Likely Cause | Safe Remediation |
| --- | --- | --- | --- |
| **1. Duplicate action submission** | Query `action_requests` by `(agent_id, idempotency_key)`; inspect `Idempotent-Replay` response header and `correlation_id`. | Client retried `POST /actions` after network blip. | Expected safe replay (`200 OK`) if payload matches; fix caller retry loop if unintended. |
| **2. Unique constraint violation** | Check logs for `IntegrityError` constraint name (`uq_approvals_one_pending_per_action`, `uq_recovery_decisions_one_active_per_execution`, `uq_background_jobs_active_dedup_key`). | Concurrent submit/approve/enqueue race. | Catch cleanly, rollback, re-read winning row (never bypass constraint). |
| **3. Deadlock / tx failure** | Inspect PostgreSQL logs / `pg_stat_activity` for lock waits and verify canonical lock order in services. | Code path acquired locks out of order or held tx too long. | Restore canonical lock order; retry idempotent tx safely after rollback. |
| **4. Connection pool exhaustion** | Check `database_pool_size` / `max_overflow` / `pool_timeout`, active sessions in `pg_stat_activity` (`idle in transaction`). | External HTTP call or slow query inside open DB session, or leaked session. | Move I/O outside transaction; verify `get_db()` teardown; tune pool sizing carefully. |
| **5. Slow query** | Run `EXPLAIN (ANALYZE, BUFFERS)` on the query; check `pg_stat_statements` and missing composite/GIN indexes. | Unbounded `OFFSET`, missing index, or JSONB expression scan. | Enforce `MAX_PAGE_OFFSET` (`10,000`), add targeted index via Alembic migration. |
| **6. Redis unavailable** | Check `/ready` (`checks.redis`), Docker container health, network policy, `REDIS_URL`/`REDIS_PASSWORD`. | Redis stopped, restarted, password rotated, or firewall block. | Restore Redis; rely on fail-closed protection for financial writes while reconciliation stays online. |
| **7. Rate-limit key persists** | Run `TTL ag:rl:v1:<scope>:<hash>` (never print secrets); inspect `fixed_window.lua` execution. | Interrupted non-atomic write (prevented by Lua) or long `window_seconds`. | Lua self-heals `ttl < 0` on next call; delete strictly stale key if misconfigured TTL. |
| **8. Worker lease expires during call** | Check `background_jobs` (`status`, `claim_generation`, `lease_expires_at`, `last_error_code = LEASE_EXPIRED`) and `worker_max_job_lifetime_seconds`. | Provider call or DB stall exceeded lease/heartbeat lifetime. | Fencing blocks stale worker writes; inspect execution state via reconciliation before manual retry. |
| **9. DB says `UNKNOWN`, provider refunded** | Compare `executions.external_reference` with provider dashboard/ledger; check `execution_attempts` and `audit_events` for `HardExecutionTimeout` / `INDETERMINATE`. | Response lost or subprocess killed after provider committed refund. | If ref exists, run `/reconcile`; if `NULL`, verify manually on provider and resolve safely—**never blind-retry**. |
| **10. Migration fails on fresh DB** | Run `uv run alembic current` and inspect traceback + failing revision in `alembic/versions/`. | Wrong `DATABASE_URL`, missing prior revision, or conflicting existing tables. | Fix root cause on clean empty DB, re-run `uv run alembic upgrade head`, verify `d7f2a9c4b1e8`. |

---

## J. Spoken Explanations & Glossary

### 2-Minute Spoken Summary (Data Architecture)
> "AgentGuard uses **PostgreSQL 16** as the single durable source of truth across 12 tables and **Redis 7** strictly for distributed rate limiting. Every agent submission is deduplicated per agent using a unique constraint on `(agent_id, idempotency_key)`, and every logical execution gets its own internal `ag_exec_` idempotency key forwarded to providers. One logical execution can have multiple immutable `execution_attempts`, so retries are never double-counted as separate executions. External provider calls always run **outside** database transactions inside an isolated subprocess, keeping locks short and preventing pool exhaustion. Background reconciliation uses PostgreSQL `FOR UPDATE SKIP LOCKED` with monotonic `claim_generation` fencing so stale workers can't overwrite reclaimed jobs. Redis runs an atomic fixed-window Lua script using HMAC-hashed keys—failing closed on financial and approval paths while keeping read-only diagnosis and reconciliation online."

### 5-Minute Deep-Dive Structure
1. **Schema & invariants (1 min):** 12 tables, `VARCHAR + CHECK` enums, UUID PKs, partial unique indexes (`approvals`, `recovery_decisions`, `background_jobs`), composite FK on `recovery_decisions -> execution_attempts`.
2. **Dual idempotency & 3-phase execution (1.5 min):** `action_requests` replay vs. `409` conflict, internal `executions.idempotency_key`, locking order, Phase 1/2/3 separation.
3. **Worker durability (1 min):** `SKIP LOCKED`, `claim_generation`, bounded `LeaseHeartbeat`, attempt-scoped reconciliation audit events.
4. **Redis & failure semantics (1 min):** Atomic `fixed_window.lua`, hashed keys, password-fingerprinted pool invalidation, fail-closed vs. fail-open matrix.
5. **Honest tradeoffs (0.5 min):** Application-level audit append-only (DB triggers deferred as `L-01`), no universal exactly-once external execution, WAL/PITR required for RPO targets.

### Compact Glossary
- **ACID:** Atomicity, Consistency, Isolation, Durability—database guarantees for safe state transitions.
- **Composite Foreign Key:** Multi-column FK ensuring `recovery_decisions.execution_attempt_id` truly belongs to `recovery_decisions.execution_id`.
- **Fencing Token (`claim_generation`):** Monotonic counter blocking stale workers from mutating reclaimed jobs.
- **GIN Index:** PostgreSQL Generalized Inverted Index accelerating JSONB lookups (`ix_policies_rules_gin`).
- **Partial Unique Index:** Unique index scoped by a `WHERE` clause (e.g., at most one `PENDING`/`APPROVED` decision per execution while preserving unlimited historical terminal rows).
- **PITR / WAL Archiving:** Point-in-Time Recovery using PostgreSQL Write-Ahead Log archives (operational prerequisite for `<= 15 min` RPO).
- **TOCTOU:** Time-of-Check to Time-of-Use race condition prevented by unique constraints and row locks.

---

## Related Documentation

- [Project Architecture Interview Guide (Step 9G-1)](README.md)
- [Backend, FastAPI, SDK & Integration Guide (Step 9G-2)](backend-and-sdk.md)
- [Execution & Recovery State Machines](../architecture/execution-and-recovery.md)
- [Production Deployment Guide](../production-deployment-guide.md)
