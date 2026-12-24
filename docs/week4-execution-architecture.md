# AgentGuard — Week 4 Architecture: Execution Controller, Verification & Crash Recovery

> Documents the **implemented and verified** Week 4 scope (Steps 4A–4D). Failure Diagnosis, the Recovery Decision Engine, automatic retries, real payment/ERP integrations, Python SDK, and the React dashboard are **future roadmap items** and are not implemented. This is an MVP implementation, not yet production-ready.

---

## 1. Complete Execution Lifecycle

```text
Gateway (RECEIVED)
  └─► Safety -> Policy -> Risk -> Evaluation (APPROVED | AWAITING_APPROVAL | REJECTED | ESCALATED)
        └─► Human Approval (when AWAITING_APPROVAL -> APPROVED | REJECTED | EXPIRED/ESCALATED)
              └─► Execution Controller (3-Phase, Agent Bearer Auth)
                    ├─ Phase 1 (short TX): lock ActionRequest -> verify APPROVED + latest Approval + adapter
                    │    -> insert Execution(EXECUTING) + ExecutionAttempt(1, STARTED)
                    │    -> ActionRequest(EXECUTING) + AuditEvent("execution.started") -> COMMIT
                    ├─ Phase 2 (NO DB TX / NO locks): adapter.execute(ExecutionCommand)
                    └─ Phase 3 (short TX): lock ActionRequest -> Execution -> Attempt
                         ├─ SUCCEEDED -> Attempt.SUCCEEDED | Execution.SUCCEEDED (completed_at set, verified_at=NULL) | Action.COMPLETED
                         ├─ FAILED    -> Attempt.FAILED    | Execution.FAILED    (completed_at set)                  | Action.FAILED
                         └─ TIMEOUT / UNKNOWN / exception -> Attempt.TIMEOUT|UNKNOWN (completed_at set)
                                                             Execution.UNKNOWN (completed_at=NULL) | Action.EXECUTING
                                                                   │
                                                                   ├─► Stale-Attempt Detector (STARTED past deadline -> UNKNOWN)
                                                                   └─► Reconciliation (3-phase claim/lookup/finalize, Reviewer Auth)
                                                                         ├─ SUCCEEDED     -> Execution.SUCCEEDED (verified_at=NULL) | Action.COMPLETED
                                                                         ├─ FAILED        -> Execution.FAILED                       | Action.FAILED
                                                                         ├─ ABSENT (auth) -> Execution.UNKNOWN + execution.reconciliation_absent | Action.EXECUTING
                                                                         └─ INDETERMINATE -> Execution.UNKNOWN (backoff) or ESCALATED (max attempts)
              └─► Outcome Verification (3-phase claim/verify/finalize, Reviewer Auth; only when Execution.SUCCEEDED & verified_at IS NULL)
                    ├─ VERIFIED      -> Execution.verified_at set (status/completed_at unchanged) | Action.COMPLETED
                    ├─ DISCREPANCY   -> Execution stays SUCCEEDED (verified_at=NULL)            | Action.ESCALATED
                    ├─ INCOMPLETE    -> skips adapter, no claim, single event                   | Action.ESCALATED
                    └─ INDETERMINATE -> backoff, then max attempts -> Action.ESCALATED
```

---

## 2. Module Responsibilities (`app/modules/execution/`)

| File | Responsibility |
|---|---|
| `adapters/base.py` | `ExecutionAdapter` protocol, `AdapterCapabilities` (5 flags, all default `False`), `AdapterOutcome`, `ReconciliationOutcome`, `VerificationOutcome`, `VerificationReasonCode`, `ExecutionCommand`, `AdapterResult`, `VerificationCommand`, `VerificationResult`. |
| `adapters/registry.py` | `AdapterRegistry` mapping `action_type` to adapters (fails closed when unregistered). |
| `adapters/mock.py` | Thread-safe deterministic in-memory `MockExecutionAdapter` (zero network calls; supports optional `reconcile_resolver` and `verification_resolver`; `supports_outcome_verification=False` by default). |
| `outcomes.py` | Pure mapping from `AdapterResult` (or unexpected exception) to `(AttemptStatus, ExecutionState, ActionState, audit_event_type)`. |
| `expected_state.py` | Pure deterministic internal expected-state builder (`payment.refund`, `payment.payout`, `inventory.read`, unsupported). |
| `repository.py` | Flush-only SQLAlchemy 2.0 queries, canonical row locking, stale/reconcilable lookups, and `audit_events` claim helpers. |
| `service.py` | Three-phase `ExecutionService` owning execution transactions, internal idempotency key generation, and replay. |
| `verification.py` | Three-phase `OutcomeVerificationService` with persistent claims, lease expiry, backoff, strict field/enum validation, and `safe_summary` discarding. |
| `recovery.py` | `StaleAttemptDetector` transitioning stuck `STARTED` attempts to `UNKNOWN` independently per row. |
| `reconciliation.py` | Three-phase `ReconciliationService` with claim leases, capability gates, zombie protection, and zero retry/escalation-on-`ABSENT` coupling. |
| `schemas.py` | Strict Pydantic v2 DTOs omitting `idempotency_key`, `claim_token`, `safe_summary`, raw payloads, and credentials. |
| `router.py` | 4 agent-authenticated endpoints + 4 reviewer-authenticated operator endpoints (all synchronous `def`). |

---

## 3. State Machines

### `ExecutionState`
- `EXECUTING → SUCCEEDED` (`completed_at` set, `verified_at = NULL`, `ActionRequest → COMPLETED`).
- `EXECUTING → FAILED` (**only** confirmed provider failure with zero side effect; `completed_at` set, `ActionRequest → FAILED`).
- `EXECUTING → UNKNOWN` (`TIMEOUT`, drop, 5xx, malformed, exception, or stale `STARTED`; `completed_at = NULL`, `ActionRequest` stays `EXECUTING`).
- `UNKNOWN → RECONCILING → SUCCEEDED | FAILED | UNKNOWN | ESCALATED`.
- `SUCCEEDED` is **immutable** during verification (a discrepancy escalates `ActionRequest` only; `Execution.status`, `completed_at`, and `result` never change).
- Reconciliation `SUCCEEDED` **never** sets `Execution.verified_at`.
- Authoritative `ABSENT` in Step 4C **always** keeps `Execution = UNKNOWN`, `completed_at = NULL`, `ActionRequest = EXECUTING`, appends `execution.reconciliation_absent`, and does **not** consult `supports_retry_after_absent`, retry, or create `RecoveryDecision`.

### `ExecutionAttemptStatus`
- Only `STARTED → {SUCCEEDED, FAILED, TIMEOUT, UNKNOWN}`.
- `ExecutionAttempt.completed_at` is **always** populated on exit from `STARTED`.
- Finalized attempts are permanently immutable (a stale `UNKNOWN` attempt remains `UNKNOWN` even after later reconciliation resolves `Execution.SUCCEEDED` or `Execution.FAILED`).

---

## 4. Persistent Claims, Leases & Zombie Protection (Zero Migrations)

Claims and backoff windows live in append-only `audit_events` (`execution_id` indexed):
- **Verification claim:** `execution.verification_attempted` (`claim_token`, `attempt_number`, `claimed_at`, `lease_expires_at`). Active leases reject concurrent callers with `409 VERIFICATION_ALREADY_IN_PROGRESS`. Indeterminate results store `next_retry_at` and reject early retries with `409 VERIFICATION_BACKOFF_ACTIVE`.
- **Reconciliation claim:** `execution.reconciliation_attempted` (`claim_token`, `attempt_number`, `claimed_at`, `lease_expires_at`). Expired `RECONCILING` leases are reclaimable; stale zombie workers fail Phase 3 with `409 STALE_RECONCILIATION_CLAIM` because `latest_claim_token != my_claim_token`.
- **Canonical lock order:** `ActionRequest → Approval → Execution → ExecutionAttempt`.

---

## 5. Idempotency & Adapter Capabilities

Three independent layers:
1. Caller API idempotency: `(agent_id, action_requests.idempotency_key)`.
2. Logical execution uniqueness: `UniqueConstraint("action_id")` on `executions`.
3. Internal provider idempotency: AgentGuard-owned globally unique `executions.idempotency_key` (`ag_exec_<uuid4>`), never copied from caller keys and never exposed through APIs, logs, or audit metadata.

Five explicit `AdapterCapabilities` flags (all default `False`):
- `supports_outcome_lookup`
- `supports_authoritative_absence` *(requires `supports_outcome_lookup`; requires bounded request lifetime, no delayed async queues, strong read-after-write consistency, adequate key retention, and reconciliation timing)*
- `supports_retry_after_absent` *(requires `supports_authoritative_absence`; reserved for Week 5)*
- `supports_retry_after_failed` *(reserved for Week 5)*
- `supports_outcome_verification`

`AdapterResult.retryable` is diagnostic metadata only and never authorizes a retry.

---

## 6. Security Boundaries

- **Agent endpoints** (Bearer API key, strictly `agent_id`-scoped, `404` on cross-agent access):
  - `POST /api/v1/actions/{action_id}/execute`
  - `GET /api/v1/actions/{action_id}/execution`
  - `GET /api/v1/actions/{action_id}/execution/attempts`
  - `GET /api/v1/executions`
- **Operator endpoints** (Reviewer auth `X-Reviewer-Key` + `X-Reviewer-ID`; Agent Bearer rejected `401`; unconfigured fails closed `503`):
  - `POST /api/v1/executions/{execution_id}/verify`
  - `POST /api/v1/executions/{execution_id}/reconcile`
  - `POST /api/v1/executions/sweep-stale`
  - `POST /api/v1/executions/reconcile-unknown`
- Never exposes `executions.idempotency_key`, `claim_token`, `safe_summary`, raw provider payloads, raw exception messages, or SQL/tracebacks.

---

## 7. Known Limitations & Deferred Work

- **Blocking adapter wall-clock timeout:** `ExecutionCommand.timeout_seconds` and `VerificationCommand.timeout_seconds` pass configured bounds into adapters, but Python cannot forcibly kill a hung synchronous thread; real HTTP adapters must configure client-level connect/read timeouts. `adapter.reconcile()` does not yet accept a `timeout_seconds` parameter.
- **No real external integrations:** Only `MockExecutionAdapter` is implemented in Week 4; real payment, order, CRM, and ERP adapters are future work.
- **Denormalized counters:** Counting `audit_events` for bounded verification/reconciliation attempts is adequate for MVP; high-throughput deployments may later add dedicated counter/lease columns.
- **Week 5 (not started):** Failure Diagnosis Engine, `RecoveryDecision` creation/approval, authorized Attempt 2+ retry (`FAILED → RECOVERY_PENDING → EXECUTING`), and background scheduling.
- **Week 6 (not started):** Python SDK, LangGraph/n8n integrations, and React + TypeScript dashboard.
