# Week 7 — Step 7F: Background Reconciliation Worker & Durable Scheduler

## 1. Architecture

AgentGuard runs a standalone, synchronous **PostgreSQL-backed durable worker** (`app/workers/`) completely decoupled from the FastAPI request lifecycle:

```text
FastAPI API Process  ──►  Existing AgentGuard Services  ──►  PostgreSQL 16 (source of truth)
                                                                  │
                                                          background_jobs table
                                                                  │
Worker Process (python -m app.workers.main) ◄─────────────────────┘
        │
        ├── StaleAttemptDetector
        ├── ReconciliationService
        ├── ApprovalService
        └── Read-only WAIT Recovery Evaluator (never executes external retries)
```

- **PostgreSQL 16** is the sole authoritative store for jobs, claims, leases, executions, approvals, recovery decisions, and audit events.
- **Redis 7** remains dedicated exclusively to distributed rate limiting (Step 7E); workers do not require Redis to process durable jobs.
- **No Celery, RabbitMQ, Kafka, or microservices.**

## 2. Durable Job Model (`background_jobs`)

Migration: `d7f2a9c4b1e8_create_background_jobs_table.py` (revises `c4d9e8f1a2b3`).

Key columns:
- `id` (`UUID` PK), `job_type` (`VARCHAR(48)` CHECK), `status` (`VARCHAR(32)` CHECK)
- `dedup_key` (`VARCHAR(160)` NOT NULL) — structured logical identity with partial unique index `uq_background_jobs_active_dedup_key` (`WHERE status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')`)
- Nullable foreign keys (`ON DELETE SET NULL`): `execution_id`, `action_request_id`, `recovery_decision_id`
- Scheduling: `scheduled_at`, `next_attempt_at` (TIMESTAMPTZ)
- Ownership & fencing: `claimed_by`, `claimed_at`, `lease_expires_at`, `claim_generation` (`INTEGER`, monotonically incremented on every claim/reclaim)
- Retry bounds: `attempt_count` (`>= 0`), `max_attempts` (`>= 1`)
- Sanitized error fields: `last_error_code` (`VARCHAR(64)`), `last_error_summary` (`VARCHAR(512)`)
- Timestamps: `created_at`, `updated_at`, `completed_at`, `dead_lettered_at`

Never stores raw payloads, credentials, API keys, JWTs, idempotency keys, or serialized executable code.

Allowed `BackgroundJobType` values:
- `STALE_EXECUTION_SCAN`
- `UNKNOWN_EXECUTION_RECONCILIATION`
- `APPROVAL_EXPIRATION`
- `WAIT_RECOVERY`
- `WORKER_MAINTENANCE`

## 3. Job State Machine

| From | Allowed Targets |
| --- | --- |
| `PENDING` | `RUNNING`, `CANCELLED` |
| `RUNNING` | `COMPLETED`, `RETRY_WAIT`, `DEAD_LETTERED`, `PENDING` (expired lease reclaim), `CANCELLED` |
| `RETRY_WAIT` | `RUNNING`, `CANCELLED` |
| `COMPLETED` | *(terminal)* |
| `DEAD_LETTERED` | *(terminal)* |
| `CANCELLED` | *(terminal)* |

Every transition is validated by `validate_job_transition()`.

## 4. Atomic Claiming & Lease Ownership

- `claim_due_jobs()` uses PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED` and **database time (`func.now()`)** to eliminate cross-worker clock skew.
- Increments `attempt_count` and `claim_generation`, sets `claimed_by`, `claimed_at`, and `lease_expires_at`, and **commits before running any handler or external call**.
- `LeaseHeartbeat` renews leases periodically via `WHERE id = :id AND status = 'RUNNING' AND claimed_by = :worker AND claim_generation = :gen`.
- `complete_job()`, `retry_job()`, `dead_letter_job()`, and `cancel_job()` enforce the exact same ownership + `claim_generation` fence so stale workers cannot overwrite reclaimed jobs.

## 5. Multiple Worker Concurrency

Multiple worker processes can run safely side by side:
- `FOR UPDATE SKIP LOCKED` prevents duplicate claims across concurrent workers.
- Partial unique index `uq_background_jobs_active_dedup_key` prevents duplicate active jobs across concurrent schedulers.
- Expired-lease reclamation (`WORKER_MAINTENANCE`) atomically increments `claim_generation` and requeues (`RUNNING -> PENDING`) or dead-letters exhausted jobs (`LEASE_EXHAUSTED`).

## 6. Stale Execution Detection & UNKNOWN Reconciliation

- `STALE_EXECUTION_SCAN` delegates to `StaleAttemptDetector.sweep_stale()` (bounded batch, canonical lock order, marks stale `STARTED` attempts `UNKNOWN`).
- `UNKNOWN_EXECUTION_RECONCILIATION` re-reads `Execution` + `ActionRequest`, checks `adapter.capabilities.supports_outcome_lookup`, and delegates strictly to `ReconciliationService.reconcile_execution()`.
- Never calls `adapter.execute()`, never creates a second `Execution`, and never generates new idempotency keys.

## 7. Stripe Safety Guarantees

- Preserves Stripe Test Mode credentials and isolation runner configuration via `build_adapter_registry(settings)`.
- Uses known refund IDs for lookup only; missing refund IDs and Stripe `404` (`ABSENT` when `supports_authoritative_absence=False`) stay `UNKNOWN` with zero retries and zero duplicate refunds.

## 8. Approval Expiration

- `APPROVAL_EXPIRATION` delegates to `ApprovalService.expire_overdue()`, using canonical locking (`ActionRequest -> Approval`).
- Concurrent reviewer approvals vs. expiration produce exactly one valid terminal state (`EXPIRED` + `ESCALATED`, or `APPROVED` if approved before expiry).

## 9. WAIT Recovery Scheduling

- `RecoveryDecisionService.execute_decision()` keeps `WAIT` non-executable (`WAIT_DECISION_NOT_EXECUTABLE`).
- `DurableScheduler.enqueue_wait_recoveries()` honors immutable schedule timestamps in `details` (`next_attempt_at`, `wait_until`, `earliest_retry_at`) and never wakes future `WAIT` decisions early.
- When due: re-reads state, cancels if decision/execution is resolved, enqueues an idempotent `UNKNOWN_EXECUTION_RECONCILIATION` job if `Execution.status == UNKNOWN` and the adapter supports lookup, and emits `worker.wait_recovery_evaluated`. Never converts `WAIT` to `RETRY`.

## 10. Retry, Backoff & Dead-Letter Handling

- Bounded exponential backoff with jitter: `delay = min(base * 2^(attempt - 1), maximum) + jitter` (`0 <= jitter <= capped * 0.2`).
- Separates **job retries** (safe transient infrastructure/lookup retries) from **business operation retries** (never authorizes external financial writes).
- `PermanentJobError` immediately dead-letters (`DEAD_LETTERED`); transient errors dead-letter once `attempt_count >= max_attempts`.
- Dead-lettered jobs never execute automatically and never mark unresolved `Execution` rows as `FAILED`.
- **Operator resolution:** Inspect `background_jobs WHERE status = 'DEAD_LETTERED'`, review `last_error_code`, `last_error_summary`, and associated `audit_events`, resolve the underlying business state via existing authorized operator endpoints (`/reconcile`, `/diagnosis`, recovery workflow), and archive/cancel rather than blindly replaying. No arbitrary public replay endpoint is exposed.

## 11. Worker Lifecycle, Configuration & Deployment

Start independently from FastAPI:

```powershell
uv run python -m app.workers.main
```

Optional Docker Compose profile:

```powershell
docker compose --profile worker up -d
```

- Handles `SIGINT` / `SIGTERM` gracefully (drains in-flight `ThreadPoolExecutor` futures, disposes SQLAlchemy engine and Redis client).
- `WORKER_ENABLED=false` exits cleanly (`0`).
- Database outages trigger bounded backoff and automatic reconnection without busy loops.
- Key env vars (commented defaults in `.env.example`): `WORKER_ENABLED`, `WORKER_POLL_INTERVAL_SECONDS`, `WORKER_BATCH_SIZE`, `WORKER_MAX_CONCURRENCY`, `WORKER_LEASE_DURATION_SECONDS`, `WORKER_LEASE_RENEWAL_INTERVAL_SECONDS`, `WORKER_MAX_JOB_ATTEMPTS`, `WORKER_BACKOFF_BASE_SECONDS`, `WORKER_BACKOFF_MAX_SECONDS`, `WORKER_*_INTERVAL_SECONDS`.

## 12. Observability & Security

- Structured logs include `worker_id`, `job_id`, `job_type`, `attempt_count`, `claim_generation`, `execution_id`, `recovery_decision_id`, `result`, `duration_ms`, `retry_delay_seconds`, and sanitized `error_code`.
- Error summaries redact API keys, Stripe keys, Bearer tokens, JWTs, and database/Redis URLs and truncate to `<= 512` chars.
- Low-cardinality `WorkerMetrics` counters track completed, retried, dead-lettered, cancelled, failed, reclaimed leases, stale-owner rejections, and reconciliation outcomes.
- Closed allowlist handler dispatch rejects arbitrary job types; zero unauthenticated worker HTTP endpoints exist.

## 13. Known Limitations

- Process-local `WorkerMetrics` counters are emitted in structured logs on shutdown (no Prometheus/OTel exporter yet).
- `WAIT` decisions with no explicit timestamp in `details` are evaluated on the next scan interval and kept safely deferred rather than auto-converted to `RETRY`.
- Docker Compose `worker` service uses `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` mounting the repo because no production `Dockerfile` exists yet.
- Dead-letter inspection uses SQL / audit events; no dedicated dashboard dead-letter management UI exists yet.
