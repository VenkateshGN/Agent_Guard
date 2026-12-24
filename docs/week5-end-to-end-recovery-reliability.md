# AgentGuard — Week 5 Step 5F: End-to-End Recovery Reliability

> Documents the **implemented and live-verified** Week 5 end-to-end reliability and failure-injection suite (`tests/integration/failure_injection.py`, `tests/integration/test_recovery_end_to_end.py`). Week 6 (SDK, framework integrations, React dashboard) has **not** started.

## 1. End-to-End Recovery Sequence

```mermaid
sequenceDiagram
    participant A as AI Agent
    participant G as Gateway / Eval / Approval
    participant E as Execution Controller
    participant P as FaultInjectingAdapter
    participant D as Diagnosis / Policy Evaluator
    participant R as RecoveryDecisionService
    participant C as Reconciliation / Stale Detector

    A->>G: POST /actions + /evaluate (+ /approve)
    A->>E: POST /actions/{id}/execute
    E->>P: execute(internal_idempotency_key)
    P-->>E: TIMEOUT (side effect may have committed)
    E-->>A: Execution=UNKNOWN, Action=EXECUTING
    A->>D: GET /executions/{id}/diagnosis
    D-->>A: NETWORK_TIMEOUT / POTENTIALLY_EXECUTED
    C->>P: reconcile(internal_idempotency_key)
    alt Provider reports SUCCEEDED
        P-->>C: SUCCEEDED
        C-->>C: Execution=SUCCEEDED, linked APPROVED RETRY -> EXECUTED
    else Provider reports authoritative ABSENT
        P-->>C: ABSENT (capability-gated)
        A->>R: POST /executions/{id}/recovery-decisions
        R-->>A: APPROVED (or PENDING if human-gated)
        R->>P: execute(same internal_idempotency_key)
        P-->>R: SUCCEEDED (Attempt 2, 1 total side effect)
        R-->>R: Decision=EXECUTED
    end
```

---

## 2. Fault-Injection Adapter & Capability Assumptions

`FaultInjectingAdapter` ([`tests/integration/failure_injection.py`](../tests/integration/failure_injection.py)) is a thread-safe test-only `ExecutionAdapter` supporting:
- Scripted outcomes: `SUCCEEDED`, `FAILED`, `TIMEOUT`, `UNKNOWN`, `ACCEPTED_THEN_TIMEOUT`, `CONNECTION_ERROR`.
- Synchronization gates (`entered_event`, `release_event`) for deterministic cross-session concurrency tests (zero arbitrary sleeps).
- Reconciliation scripting (`SUCCEEDED`, `FAILED`, `ABSENT`, `INDETERMINATE`).
- External side-effect ledger deduplicating strictly by internal `executions.idempotency_key` when `deduplicates_by_idempotency_key=True`.

**AgentGuard guarantees vs. Provider guarantees:**
- *AgentGuard enforces:* single logical `Execution`, stable internal `idempotency_key`, sequential immutable `ExecutionAttempt`s, single active `RecoveryDecision` (`uq_recovery_decisions_one_active_per_execution`), canonical lock order, no DB locks during provider calls, retry budget snapshot immutability, fail-closed diagnosis/policy/capability gates, and atomic append-only audits.
- *External providers must enforce:* honoring idempotency keys across retries, strong read-after-write consistency when claiming `supports_authoritative_absence=True`, and bounded request lifetimes with no delayed async queues.

---

## 3. Verified Scenarios (A–J)

| Scenario | Verified Behavior |
|---|---|
| **A — Happy path + verification** | 1 `Execution`, 1 `Attempt`, 0 `RecoveryDecision`s, `verified_at` set, `ActionRequest=COMPLETED`, 1 side effect. |
| **B — Accepted then timeout** | `Execution=UNKNOWN`, `POTENTIALLY_EXECUTED`, unsafe `RETRY` rejected (`409`), reconciliation confirms `SUCCEEDED`, 1 side effect. |
| **C — Timeout → authoritative `ABSENT` → retry** | `ABSENT` keeps `UNKNOWN`, `RETRY` approved, Attempt 2 reuses same internal `idempotency_key`, `SUCCEEDED`, `Decision=EXECUTED`, 1 side effect. |
| **D — Crash after Phase 1 (before provider)** | Stale detector marks `STARTED → UNKNOWN`; reconciliation returns `ABSENT`; no duplicate attempt; `execute_calls == 0`; `Decision` remains `APPROVED`. |
| **E — Crash after provider (before Phase 3)** | Side effect committed in provider ledger; reconciliation recovers `SUCCEEDED`; linked `APPROVED` `RETRY` finalized to `EXECUTED` via Step 5E hook; 1 side effect. |
| **F — Retry budget exhaustion** | Snapshot `max_total_attempts=2` blocks 3rd attempt even when mutable runtime `Settings.recovery_max_retry_attempts=10`. |
| **G/H — Duplicates & concurrent races** | Caller replay (`Idempotent-Replay: true`), conflict (`409`), concurrent `execute_decision()` serialized (`409 EXECUTION_NOT_RETRYABLE`), 1 side effect. |
| **I/J — Failure categories, `DENY` & redaction** | `HTTP_503` classified `POTENTIALLY_EXECUTED`, `DENY` stays `INELIGIBLE`, zero leakage of API/reviewer/idempotency keys, payloads, context, or raw exception strings. |

---

## 4. Known Limitations & Production Assumptions

- Simulated process crashes commit Phase 1 and skip Phase 2/3 in-process rather than issuing `SIGKILL` against a separate OS process.
- Real HTTP adapters must configure client-level connect/read timeouts and truthfully declare the five `AdapterCapabilities` flags.
- Shared-key reviewer authentication (`X-Reviewer-Key` + `X-Reviewer-ID`) remains an MVP control.
- `COMPENSATE` remains record-only and `WAIT` has no background scheduler.
