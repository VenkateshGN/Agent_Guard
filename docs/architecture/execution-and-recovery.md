# Execution & Recovery State Machines

Every state name and transition below is derived directly from `app/core/enums.py`, `app/modules/execution/outcomes.py`, `app/modules/execution/reconciliation.py`, `app/modules/execution/recovery.py`, `app/modules/recovery/service.py`, and `app/workers/state_machine.py`.

## 1. Logical Execution State (`ExecutionState`)

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> EXECUTING: "Phase 1 execution start"
    [*] --> EXECUTING: "ExecutionService creates row directly in EXECUTING"

    EXECUTING --> SUCCEEDED: "AdapterOutcome.SUCCEEDED (confirmed)"
    EXECUTING --> FAILED: "AdapterOutcome.FAILED (zero side effect)"
    EXECUTING --> UNKNOWN: "TIMEOUT / UNKNOWN / malformed / stale sweep"

    UNKNOWN --> RECONCILING: "ReconciliationService claim (lease acquired)"
    RECONCILING --> SUCCEEDED: "Provider confirms SUCCEEDED"
    RECONCILING --> FAILED: "Provider confirms FAILED"
    RECONCILING --> UNKNOWN: "INDETERMINATE or ABSENT (with backoff)"
    RECONCILING --> ESCALATED: "Max reconciliation attempts exceeded"

    FAILED --> RECOVERY_PENDING: "RETRY decision executed (Phase 1 prep)"
    UNKNOWN --> RECOVERY_PENDING: "Authoritative ABSENT retry eligibility only"
    RECOVERY_PENDING --> EXECUTING: "Attempt N+1 started (same execution idempotency_key)"

    UNKNOWN --> ESCALATED: "Manual/policy escalation or unresolvable outcome"
    SUCCEEDED --> [*]
    FAILED --> [*]
    ESCALATED --> [*]
```

> **Note:** `ExecutionState` contains **no** `TIMEOUT` value. A timeout is recorded on `ExecutionAttempt.status = TIMEOUT`, while the logical `Execution.status` transitions to **`UNKNOWN`** (`completed_at = NULL`, `ActionRequest.status = EXECUTING`). This guarantees that an ambiguous timeout is never treated as a confirmed zero-side-effect failure.

## 2. Per-Attempt State (`ExecutionAttemptStatus`)

Each attempt row represents one outbound invocation attempt and is immutable once it leaves `STARTED`.

```mermaid
stateDiagram-v2
    [*] --> STARTED: "Phase 1 commits attempt row"
    STARTED --> SUCCEEDED: "AdapterOutcome.SUCCEEDED"
    STARTED --> FAILED: "AdapterOutcome.FAILED (authoritative no-side-effect)"
    STARTED --> TIMEOUT: "AdapterOutcome.TIMEOUT (maps Execution -> UNKNOWN)"
    STARTED --> UNKNOWN: "AdapterOutcome.UNKNOWN / exception / StaleAttemptDetector sweep"

    SUCCEEDED --> [*]
    FAILED --> [*]
    TIMEOUT --> [*]
    UNKNOWN --> [*]
```

## 3. Recovery Decision State (`RecoveryDecisionStatus`)

A partial unique index on `recovery_decisions(execution_id)` permits at most one active decision (`PENDING` or `APPROVED`) per execution. Terminal states (`EXECUTED`, `DENIED`, `CANCELLED`) release that uniqueness constraint.

```mermaid
stateDiagram-v2
    [*] --> PENDING: "Human approval required"
    [*] --> APPROVED: "Auto-approved by RecoveryPolicyEvaluator"
    [*] --> EXECUTED: "Auto-completed NO_ACTION (when eligible)"

    PENDING --> APPROVED: "Reviewer approves"
    PENDING --> DENIED: "Reviewer denies"
    PENDING --> CANCELLED: "Reviewer cancels"

    APPROVED --> EXECUTED: "RETRY Phase 3 resolves, RECONCILE completes, or NO_ACTION executes"
    APPROVED --> CANCELLED: "Cancelled before active attempt / reconciliation claim"
    APPROVED --> APPROVED: "RETRY ends TIMEOUT/UNKNOWN (stays APPROVED until reconciled)"

    EXECUTED --> [*]
    DENIED --> [*]
    CANCELLED --> [*]
```

**Supported `RecoveryAction` values** (`app/core/enums.py`): `RETRY`, `RECONCILE`, `COMPENSATE`, `WAIT`, `ESCALATE`, `NO_ACTION`.

- **`RETRY` is never blind:** Financial/side-effecting operations require either authoritative confirmation of zero side effect (`FAILED` with adapter `supports_retry_after_failed = True`) or **attempt-scoped** authoritative `ABSENT` reconciliation (`supports_authoritative_absence = True` and `supports_retry_after_absent = True`).
- **Ambiguous retry retention:** While a spawned retry attempt is `STARTED` or ends `TIMEOUT`/`UNKNOWN`, the linked `RecoveryDecision` remains `APPROVED` and cannot be reused to spawn another attempt; the Week 5 reconciliation completion hook (`reconciliation.py`) transitions it to `EXECUTED` once resolved.

## 4. Background Job State (`BackgroundJobStatus`)

Validated strictly by `ALLOWED_JOB_TRANSITIONS` in `app/workers/state_machine.py`.

```mermaid
stateDiagram-v2
    [*] --> PENDING: "DurableScheduler enqueue_idempotent()"
    PENDING --> RUNNING: "Worker claim (SKIP LOCKED, claim_generation++)"
    PENDING --> CANCELLED: "Ineligible before start"

    RUNNING --> COMPLETED: "Handler succeeds"
    RUNNING --> RETRY_WAIT: "Transient error or WAIT_RECOVERY deferred"
    RUNNING --> PENDING: "Expired-lease reclamation (claim_generation++)"
    RUNNING --> DEAD_LETTERED: "Permanent error or max_attempts exhausted"
    RUNNING --> CANCELLED: "CancelJobSignal (e.g., already resolved or backoff)"

    RETRY_WAIT --> RUNNING: "next_attempt_at due"
    RETRY_WAIT --> CANCELLED: "Cancelled before retry"

    COMPLETED --> [*]
    DEAD_LETTERED --> [*]
    CANCELLED --> [*]
```

## 5. Adapter Capabilities (Why Not All Providers Can Auto-Retry)

| Capability Flag | `MockExecutionAdapter` (dev/test only) | `StripeRefundTestAdapter` (Test Mode only) | Operational Effect |
| --- | --- | --- | --- |
| `supports_outcome_lookup` | `True` | `True` | Supports direct `GET /v1/refunds/{re_...}` when `external_reference` is known. |
| `supports_authoritative_absence` | `True` | **`False`** | Stripe 404/unknown reference does **not** prove no refund was created. |
| `supports_retry_after_absent` | `True` | **`False`** | Lost Stripe POST response is reconciled only when ID is known; never blind-retried. |
| `supports_retry_after_failed` | `True` | **`False`** | Stripe failures do not authorize automatic recovery retries in MVP. |
| `supports_outcome_verification` | `False` | `True` | Post-execution `verify()` checks status, amount, currency, optional `order_id`, and `payment_intent_id`/`charge_id` (`TARGET_MISMATCH`). |
| `is_in_process_mock` | `True` | Omitted (`False`) | Stripe adapter runs inside `SubprocessExecutionRunner` with hard timeout isolation. |

**Stripe `pending` refunds:** Mapped to `AdapterOutcome.UNKNOWN` (with `external_reference` persisted) rather than `SUCCEEDED`, so reconciliation tracks settlement to `succeeded`, `failed`, or `canceled`.
