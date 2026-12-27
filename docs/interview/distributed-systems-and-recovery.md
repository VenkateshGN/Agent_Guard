# AgentGuard — Distributed Systems & Recovery Interview Guide

Source-verified distributed-systems interview reference for **AgentGuard** (`week9-security-hardening`, commit `2a53953`). Every module path, class, function, config value, and test reference matches the real repository (`app/modules/execution/`, `app/modules/diagnosis/`, `app/modules/recovery/`, `app/workers/`—note there is no `app/modules/worker/` or `app/modules/verification/` directory; verification lives at `app/modules/execution/verification.py`).

---

## A. Distributed Systems Fundamentals

- **Network boundaries & partial failures:** Every external provider call crosses an unreliable network where requests can hang, drop after commit, or return malformed `5xx`/`429` responses. Unlike a local function call, **no response never implies no side effect**.
- **Synchronous vs. asynchronous execution:**
  - *Synchronous (`api`):* Action submission, evaluation, approval, three-phase execution, verification, diagnosis, recovery decision CRUD, and dashboard reads.
  - *Asynchronous (`app/workers/`):* `STALE_EXECUTION_SCAN`, `UNKNOWN_EXECUTION_RECONCILIATION`, `APPROVAL_EXPIRATION`, `WAIT_RECOVERY`, and `WORKER_MAINTENANCE`. The worker never calls `adapter.execute()`.
- **Delivery semantics:**
  - *At-most-once:* Never retry ambiguous calls (risk: silent drop, zero duplicate).
  - *At-least-once:* Retry until confirmed (risk: duplicate side effects without idempotency).
  - *Exactly-once:* **Cannot generally be guaranteed** across arbitrary external HTTP systems without distributed 2PC or provider-side transactional guarantees. AgentGuard combines layered idempotency, isolated hard timeouts, fail-closed `UNKNOWN`, and reconciliation-before-retry—explicitly avoiding any claim of universal exactly-once execution.
- **Eventual consistency:** While an execution is `UNKNOWN` or `RECONCILING`, `ActionRequest` remains `EXECUTING` until reconciliation or operator escalation converges AgentGuard's state with the external provider.

---

## B. Idempotency

| Layer | Storage / Header | Constraint | Behavior |
| --- | --- | --- | --- |
| **Submission** | `action_requests.idempotency_key` (`Idempotency-Key` header) | `uq_action_requests_agent_idempotency` | Same key + identical canonical payload (`canonical_request_fingerprint()`) → `200 OK` + `Idempotent-Replay: true`. Different payload → `409 IDEMPOTENCY_KEY_CONFLICT`. |
| **Execution** | `executions.idempotency_key` (`ag_exec_...`) | `uq_executions_action_id`, `uq_executions_idempotency_key` | Generated once per logical execution; never returned to callers or dashboard DTOs. Reused across attempts. |
| **Provider** | Stripe `Idempotency-Key` header (`StripeRefundTestAdapter`) | Provider-enforced | Sent on every `POST /v1/refunds`; prevents duplicate refunds if the provider honors the key. |

Concurrent duplicate inserts trigger PostgreSQL `IntegrityError`, caught by `_is_idempotency_unique_violation()` (`app/modules/gateway/service.py`), which rolls back cleanly, re-reads the winning row, and resolves replay vs. conflict deterministically.

---

## C. Execution Lifecycle & Ambiguous Outcomes

- **Three-phase execution (`app/modules/execution/service.py`):**
  1. **Phase 1 (DB tx):** Lock `ActionRequest` / `Approval`, create `Execution = EXECUTING` and `ExecutionAttempt = STARTED`, commit and release DB locks.
  2. **Phase 2 (no DB lock):** Execute non-mock adapters inside `SubprocessExecutionRunner` (`app/modules/execution/isolation/runner.py`) with compact UTF-8 JSON IPC (`MAX_JSON_DEPTH = 32`), hard termination on timeout (`execution_timeout_seconds=10.0`, per-adapter overrides), and `BaseException` cleanup in `finally:`.
  3. **Phase 3 (DB tx):** Re-acquire locks in canonical order and persist mapped outcome (`map_adapter_result()` in `app/modules/execution/outcomes.py`) + append-only `AuditEvent`.
- **Outcome mapping invariants (`outcomes.py`):**
  - `AdapterOutcome.SUCCEEDED` → attempt `SUCCEEDED`, execution `SUCCEEDED`, action `COMPLETED`, `completed_at` set.
  - `AdapterOutcome.FAILED` → attempt `FAILED`, execution `FAILED`, action `FAILED` (**only** when provider confirms zero side effect).
  - `AdapterOutcome.TIMEOUT` → attempt **`TIMEOUT`**, execution **`UNKNOWN`** (`completed_at = NULL`), action `EXECUTING`.
  - `AdapterOutcome.UNKNOWN`, malformed result, or unexpected exception → attempt `UNKNOWN`, execution `UNKNOWN`, action `EXECUTING`.
  - **`AdapterResult.retryable` is ignored completely.**
- **Stale-attempt detection (`app/modules/execution/recovery.py`):** `StaleAttemptDetector.sweep_stale()` uses SQLAlchemy `case(...)` on JSONB `request_metadata["adapter"].astext` to push per-adapter cutoffs (`resolve_execution_timeout(adapter) + stale_attempt_grace_seconds`, default grace `30.0s`) into PostgreSQL before `LIMIT`, avoiding batch starvation of short-timeout adapters.
- **Independent outcome verification (`app/modules/execution/verification.py` + `expected_state.py`):** Queries provider `GET` state against internally derived `expected_state` (`amount`, `currency`, optional `order_id`, and `payment_intent_id`/`charge_id` via `TARGET_MISMATCH`). `verified_at` is stamped **only** on `VERIFIED`.

---

## D. Recovery Architecture

- **Failure diagnosis (`app/modules/diagnosis/classifier.py`):** Read-only `FailureClassifier.classify()` maps sanitized evidence to closed enums: `FailureCategory` (`AUTHENTICATION_FAILURE`, `AUTHORIZATION_FAILURE`, `VALIDATION_FAILURE`, `RATE_LIMITED`, `PROVIDER_UNAVAILABLE`, `NETWORK_TIMEOUT`, `CONNECTION_FAILURE`, `BUSINESS_REJECTION`, `VERIFICATION_DISCREPANCY`, `UNKNOWN_FAILURE`) and `FailureCertainty` (`CONFIRMED_NO_SIDE_EFFECT`, `POTENTIALLY_EXECUTED`, `CONFIRMED_EXECUTED_INCONSISTENT`, `INSUFFICIENT_EVIDENCE`).
- **Six `RecoveryAction` strategies (`app/core/enums.py`):** `RETRY`, `RECONCILE`, `COMPENSATE`, `WAIT`, `ESCALATE`, `NO_ACTION`.
- **Retry eligibility (`app/modules/recovery/eligibility.py`):** `evaluate_strategy_eligibility()` enforces:
  - Total attempt cap (`recovery_max_retry_attempts = 3`, including attempt #1).
  - Either confirmed zero side effect (`FAILED` + `supports_retry_after_failed = True`) **or** attempt-scoped authoritative `ABSENT` reconciliation (`supports_authoritative_absence = True` + `supports_retry_after_absent = True`).
  - Stale `execution.reconciliation_absent` or `execution.reconciled_failed` events from earlier attempts cannot authorize a retry after a newer ambiguous attempt (`C-01` / `M-04`).
  - Active `RecoveryDecision` (`PENDING` / `APPROVED`) stays `APPROVED` if its retry attempt ends `TIMEOUT`/`UNKNOWN`—preventing reuse until the Week 5 reconciliation completion hook (`_finalize_linked_retry_decision_locked()` in `reconciliation.py`) marks it `EXECUTED`.
- **Actual backoff implementations:**
  - *Reconciliation & recovery retries (`app/core/config.py`):* **Fixed-interval backoff** (`reconciliation_backoff_seconds = 30.0`, `recovery_retry_backoff_seconds = 30.0`), enforced via `next_retry_at` in audit events (including `ABSENT` outcomes via Phase 3A `M-10.4`).
  - *Background worker job retries (`app/workers/backoff.py`):* **Bounded exponential backoff with jitter**: `min(base * 2^(attempt - 1), max) + uniform(0, capped * 0.2)` (`worker_backoff_base_seconds = 5.0`, `worker_backoff_max_seconds = 300.0`).
- **Compensation vs. rollback:** Local DB errors roll back atomically. External side effects cannot be rolled back by SQL; `COMPENSATE` models a separate forward compensating action (evaluated by policy; not auto-executed for refunds in MVP).
- **Reconciliation (`app/modules/execution/reconciliation.py`):** `_invoke_adapter_reconcile()` passes `timeout_seconds=settings.reconciliation_timeout_seconds` to signature-compatible adapters. When `attempt_count >= reconciliation_max_attempts` (default `3`), `_escalate_locked()` moves both `Execution` and `ActionRequest` to `ESCALATED`.

---

## E. Background Workers & Concurrency (`app/workers/`)

- **PostgreSQL queue:** `background_jobs` table with partial unique dedup (`uq_background_jobs_active_dedup_key` where `status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')`) and strict `ALLOWED_JOB_TRANSITIONS` (`app/workers/state_machine.py`).
- **Claiming & fencing (`job_claim.py`, `lease.py`):**
  - `claim_due_jobs()` uses `SELECT ... FOR UPDATE SKIP LOCKED`, increments `claim_generation`, and sets `claimed_by`, `claimed_at`, `lease_expires_at` (`worker_lease_duration_seconds = 60.0`).
  - `LeaseHeartbeat` renews every `worker_lease_renewal_interval_seconds` (`20.0s`), bounded by `worker_max_job_lifetime_seconds` (`600.0s`) so a hung in-process job cannot renew forever.
  - Conditional writes (`WHERE claimed_by = :owner AND claim_generation = :gen`) fence stale workers if a lease expired and was reclaimed.
- **Deferred wake accounting:** `defer_job()` (Phase 3A `M-10.6`) requeues early-woken `WAIT_RECOVERY` jobs without burning `attempt_count`, while still advancing `claim_generation`.
- **Canonical lock ordering:** `ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision` across execution, approval, reconciliation, and recovery services prevents deadlocks.

---

## F. Real Week 8 Scenarios (`tests/integration/test_week8_e2e_stripe_scenarios.py`)

| Scenario | Test Function | What Happens | Provider Counts | Final State |
| --- | --- | --- | --- | --- |
| **A — Happy Path** | `test_scenario_a_successful_refund_isolated_stripe_and_verified` | Approved refund runs in isolated subprocess → returns `re_demo_000001` (`succeeded`) → independent `verify()` checks amount, currency, order ID, target. | `side_effect = 1`, `POST = 1`, `lookup = 1` | `Action=COMPLETED`, `Execution=SUCCEEDED`, `verified_at` set (`VERIFIED`). |
| **B1 — Known-Ref Ambiguous** | `test_scenario_b1_known_reference_ambiguous_reconciled_by_worker_and_verified` | Provider creates refund and reference is persisted, but attempt ends `TIMEOUT` (`Execution=UNKNOWN`). Diagnosis: `NETWORK_TIMEOUT` / `POTENTIALLY_EXECUTED` → `RECONCILE`. Background worker executes `GET /v1/refunds/re_demo_000001` → resolves `SUCCEEDED` → `verify()` confirms. | `side_effect = 1`, `POST = 1`, `lookup = 2` (reconcile + verify), `0` blind retries | `Attempt #1 = TIMEOUT` (immutable), `Execution=SUCCEEDED`, `Action=COMPLETED`, `VERIFIED`. |
| **B2 — Unknown-Ref Hard Timeout** | `test_scenario_b2_unknown_reference_hard_timeout_stays_unknown_then_escalates` | Provider creates refund then hangs (`hang_after_create`). Subprocess runner kills child at deadline (`HardExecutionTimeout`). `external_reference = NULL`. Stripe has `supports_authoritative_absence = False`. Reconcile #1 → `INDETERMINATE`; Reconcile #2 → `ESCALATED`. | `side_effect = 1`, `POST = 1`, `lookup = 0`, `0` blind retries | `Attempt #1 = TIMEOUT`, `Execution=ESCALATED`, `Action=ESCALATED`, `verified_at = NULL`. |

---

## G. 25 Technical Interview Q&As

1. **Why can't HTTP APIs give exactly-once execution?** A crash or timeout after sending bytes leaves the sender unable to distinguish "never received" from "committed, response lost" without distributed 2PC.
2. **At-most-once vs. at-least-once?** At-most-once never retries (safe against duplicates, risks missed work). At-least-once retries until ack (safe against drops, requires strict idempotency).
3. **Why three idempotency layers?** Caller dedupes action submission; execution key stays stable across attempts; provider key dedupes downstream side effects.
4. **Why separate caller and internal idempotency keys?** Prevents leaking internal provider correlation/keys to agents and lets AgentGuard control provider key format and lifecycle independently.
5. **What does `UNKNOWN` signify?** Ambiguous external outcome (`completed_at = NULL`, `ActionRequest = EXECUTING`)—never treated as confirmed failure.
6. **Why ignore `AdapterResult.retryable`?** Adapters shouldn't self-authorize retries; only `RecoveryPolicyEvaluator` evaluates evidence, risk, caps, and adapter capabilities.
7. **When is a `RETRY` decision eligible?** Only after `FAILED` (with `supports_retry_after_failed=True`) or attempt-scoped authoritative `ABSENT` (with both absence flags `True`), under `recovery_max_retry_attempts`.
8. **Why scope `reconciliation_absent` to a specific attempt?** Without scoping, stale absence from Attempt #1 could authorize Attempt #3 after Attempt #2 actually timed out after committing a refund (`C-01`).
9. **Why hold `RecoveryDecision` in `APPROVED` on ambiguous retry?** Marking it `EXECUTED` prematurely hides unresolved state; allowing reuse would spawn duplicate attempts. The Week 5 hook closes it once reconciled.
10. **Fixed vs. exponential backoff in AgentGuard?** Worker job retries use bounded exponential backoff + 20% jitter (`app/workers/backoff.py`); reconciliation/recovery retries use fixed `next_retry_at` intervals (`30s` default).
11. **Why add jitter to worker retries?** Prevents thundering-herd retries if many jobs fail simultaneously during a transient outage.
12. **What is `COMPENSATE` vs. DB rollback?** Rollback undoes uncommitted SQL state; compensation executes a new forward action (e.g., reversal) after a committed external side effect.
13. **Why `SKIP LOCKED` instead of RabbitMQ/Kafka?** Reuses PostgreSQL ACID state with zero extra broker infrastructure and guarantees atomic job-row + state consistency.
14. **How does `claim_generation` prevent split-brain writes?** Every claim/reclaim increments the counter; stale workers' updates require `WHERE claim_generation = :old`, matching 0 rows after reclaim.
15. **Why bound `LeaseHeartbeat` lifetime?** Without `worker_max_job_lifetime_seconds`, a deadlocked in-process job renews its lease forever and can never be reclaimed (`M-10.5`).
16. **How does `StaleAttemptDetector` avoid starvation?** SQL `case(...)` applies per-adapter timeout + grace cutoffs *before* `LIMIT`, so slow adapters don't crowd out short-timeout stale rows (`M-10.2`).
17. **Why release DB locks before Phase 2?** Prevents pool exhaustion, lock contention, and deadlocks during slow or hung HTTP calls.
18. **How does subprocess isolation improve reliability?** Hard-kills hung SDK/network calls, enforces compact JSON IPC bounds, and cleans up child processes on `BaseException`/`KeyboardInterrupt` (`M-10.3`).
19. **What happens on a Stripe `pending` refund?** Mapped to `UNKNOWN` with `external_reference` persisted (never prematurely `SUCCEEDED`), allowing reconciliation to track settlement (`M-05`).
20. **Why does Scenario B2 have `lookup_count = 0`?** `external_reference` is `NULL` and Stripe doesn't support authoritative lookup-by-idempotency-key in this adapter; guessing an ID would be unsafe.
21. **How are deadlocks prevented?** Canonical lock ordering (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) across all mutating services.
22. **Why keep `ExecutionAttempt` immutable after leaving `STARTED`?** Preserves an accurate historical ledger of every outbound call, even after later reconciliation updates `Execution`.
23. **Difference between `execution_attempts` and reconciliation attempts?** `execution_attempts` count side-effecting outbound calls; reconciliation checks are read-only lookups recorded as `audit_events`.
24. **What is `defer_job()`?** Requeues early-woken `WAIT_RECOVERY` jobs into `RETRY_WAIT` without incrementing `attempt_count` (preserving `claim_generation` fencing), avoiding premature dead-lettering.
25. **What remains deferred?** Fetch-time DNS pinning, live production payment adapter, Stripe lookup-by-metadata, and `L-07` (`CANCELLED` job churn during reconciliation backoff, non-atomic reclaim audit, scheduler `_last_run` timing).

---

## H. 10 Practical Debugging Scenarios

| Scenario | Investigation | Likely Cause | Safe Remediation | Never Do |
| --- | --- | --- | --- | --- |
| **1. Duplicate refund submission** | Check `action_requests` `(agent_id, idempotency_key)` & `Idempotent-Replay`. | Caller retried `POST /actions`. | Return replay if identical; inspect `409` if payload drifted. | Never mint a fresh key blindly to "make it go through". |
| **2. Timeout after side effect** | Check `Execution.status`, `Attempt.status`, `external_reference`, provider ledger. | Response lost or hard timeout post-commit. | Reconcile known ref; escalate if `NULL`. | Never mark `FAILED` or auto-retry. |
| **3. Connection reset** | Check `StripeConnectionError` / `UNKNOWN`, `audit_events`, provider state. | TCP reset mid-flight (`httpx.RequestError`). | Treat as `POTENTIALLY_EXECUTED` → `RECONCILE`. | Never assume packet didn't reach provider. |
| **4. Worker crashes mid-job** | Check `background_jobs` (`RUNNING`, expired `lease_expires_at`), `worker_maintenance` logs. | `SIGKILL`/OOM/deploy restart. | `reclaim_expired_leases()` increments `claim_generation` and requeues safely. | Never manually flip job to `COMPLETED`. |
| **5. Lease expires while active** | Inspect `LeaseHeartbeat.lease_lost`, `worker_max_job_lifetime_seconds`, DB stalls. | Slow call exceeded lease or max lifetime. | Fencing rejects stale write; check execution state before retry. | Never disable `claim_generation` checks. |
| **6. Competing workers grab jobs** | Check `claim_due_jobs()` `SKIP LOCKED`, `uq_background_jobs_active_dedup_key`. | Normal concurrent polling. | `SKIP LOCKED` assigns disjoint rows; verify indexes exist. | Never remove `SKIP LOCKED` or dedup index. |
| **7. Reconciliation reports `ABSENT`** | Check `supports_authoritative_absence`, `reconciled_attempt_id`, `next_retry_at`. | Provider eventually consistent or never committed. | Honor backoff; only consider retry if adapter truly supports `ABSENT` + retry. | Never use stale `ABSENT` from an earlier attempt. |
| **8. Provider lookup unavailable** | Check `execution.reconciliation_indeterminate`, HTTP 5xx/timeout, backoff. | Outage/rate-limit on provider `GET`. | Keep `UNKNOWN`, wait past `next_retry_at`, escalate at max attempts. | Never interpret lookup failure as absence. |
| **9. Retry limit exhausted** | Check `recovery_max_retry_attempts` / `reconciliation_max_attempts` and `audit_events`. | Persistent failure or unresolved ambiguity. | Escalate to human operator; inspect provider directly. | Never raise cap blindly in production without diagnosis. |
| **10. DB & provider disagree** | Compare `executions.external_reference`, `result`, `verified_at` vs. provider ledger; inspect `DISCREPANCY` / `TARGET_MISMATCH`. | Manual provider change, `pending -> failed`, or wrong target. | Escalate and record explicit operator resolution + audit trail. | Never overwrite `execution_attempts` history. |

---

## I. Spoken Explanations & Glossary

### 2-Minute Explanation (Distributed Systems & Recovery)
> "The hardest problem in AI-agent middleware is a **partial failure**: the provider commits a refund, then the network drops before returning a response. In AgentGuard, we never pretend to have universal exactly-once HTTP execution. Instead, we layer three idempotency keys, run external adapters inside isolated subprocesses with hard timeouts outside database transactions, and separate `TIMEOUT` on individual attempts from `UNKNOWN` on the logical execution. Our deterministic Diagnosis Engine classifies timeouts as `POTENTIALLY_EXECUTED` and routes them to `RECONCILE`, never blind `RETRY`. A PostgreSQL-backed worker claims reconciliation jobs with `SKIP LOCKED` and fences stale workers using monotonic `claim_generation` tokens. On Stripe, where absence cannot be proven without a refund ID, lost responses safely escalate rather than guessing a lookup or double-refunding."

### 5-Minute Deep-Dive Outline
1. **Partial failure & why `UNKNOWN` exists (1 min):** `outcomes.py`, `ExecutionState` vs. `ExecutionAttemptStatus`.
2. **Three-phase execution & subprocess isolation (1 min):** Locking order, IPC bounds, `BaseException` cleanup.
3. **Diagnosis, eligibility & attempt-scoped evidence (1 min):** `FailureClassifier`, `C-01`/`M-04`, `APPROVED` retention, fixed vs. exponential backoff.
4. **Durable worker & fencing (1 min):** `SKIP LOCKED`, `claim_generation`, bounded `LeaseHeartbeat`, `defer_job()`.
5. **Week 8 Scenarios A, B1, B2 (1 min):** Concrete side-effect and lookup counts proving zero blind retries.

### Compact Glossary
- **Backoff with Jitter:** Exponential wait (`min(base * 2^(n-1), max)`) plus random spread to avoid synchronized retry storms.
- **Compensating Action:** New forward operation mitigating a previously committed external side effect.
- **Fencing Token:** Monotonically increasing ownership token (`claim_generation`) blocking stale writes.
- **`INDETERMINATE`:** Reconciliation outcome meaning provider state could not be confirmed (`UNKNOWN` remains until resolved or escalated).
- **Lease:** Time-bounded exclusive claim (`lease_expires_at`) on a background job row.
- **Partial Failure:** Network/crash failure where one side may have committed while the caller received no confirmation.

---

## Related Documentation

- [Project Architecture Interview Guide (Step 9G-1)](README.md)
- [Backend, FastAPI, SDK & Integration Guide (Step 9G-2)](backend-and-sdk.md)
- [Database Design, PostgreSQL & Redis Guide (Step 9G-3)](database-and-redis.md)
- [AI Agents, LangGraph & Middleware Guide (Step 9G-4)](ai-agents-and-langgraph.md)
- [Execution & Recovery State Machines](../architecture/execution-and-recovery.md)
- [Week 8 End-to-End Demo Guide](../week8-end-to-end-demo-guide.md)
