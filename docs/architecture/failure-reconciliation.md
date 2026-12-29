# Failure Diagnosis, Reconciliation & Safe Recovery

Explains how AgentGuard handles ambiguous execution outcomes without blind retries or fabricated provider references.

## Decision & Reconciliation Flow

```mermaid
flowchart TD
    EX["Phase 2: Subprocess Adapter Call"] -->|"Confirmed Success"| OK["Execution: SUCCEEDED -> Verify Expected State"]
    EX -->|"Confirmed Zero Side Effect"| FL["Execution: FAILED (Safe Diagnosis)"]
    EX -->|"Timeout / Crash / Lost Ack"| UNK["Execution: UNKNOWN (Attempt: TIMEOUT / UNKNOWN)"]
    UNK --> DIAG["FailureDiagnosisService (Closed Taxonomy, Redacted Evidence)"]
    DIAG --> REC["ReconciliationService (No DB Locks During Provider GET)"]
    REC -->|"Provider Confirms Succeeded"| OK
    REC -->|"Authoritative ABSENT"| ABS["Cancel Stale Approved RETRY -> Policy-Gated Recovery"]
    REC -->|"No Ref / Non-Authoritative Provider"| IND["INDETERMINATE -> ESCALATED (Human Review)"]
    ABS -->|"Policy Allows Retry"| RET["New Traced ExecutionAttempt"]
    IND --> HUM["Operator Intervention Recorded in Audit Trail"]
```

## Outcome Semantics

| Outcome | Meaning | Blind Retry Allowed? | Next Step |
|---|---|---|---|
| `SUCCEEDED` + `VERIFIED` | Provider state matches internal expected state (including refund target checks). | No | Complete (`ActionRequest = COMPLETED`). |
| `FAILED` | Confirmed zero external side effect (e.g., validation/provider rejection before commit). | Only via governed recovery policy | Review diagnosis; decide `RETRY` or `NO_ACTION`. |
| `UNKNOWN` | Timeout, crash, or lost acknowledgment — side effect **may have occurred**. | **Never** | Diagnose (`POTENTIALLY_EXECUTED`) and reconcile first. |
| Authoritative `ABSENT` | Provider authoritatively proved the operation did not execute. | Policy-gated only | Stale approved `RETRY` cancelled; new attempt traceable. |
| `INDETERMINATE` | Missing `external_reference` or provider has `supports_authoritative_absence = False` (e.g., Stripe). | **Never** | Remain `UNKNOWN`; escalate (`ESCALATED`) for human review. |

## Worker Lease & Fencing Guarantees

1. Workers claim durable `background_jobs` rows via PostgreSQL `FOR UPDATE SKIP LOCKED`.
2. Each claim receives a monotonically incremented `claim_generation`.
3. `LeaseHeartbeat` renews the lease periodically and tolerates transient DB errors without falsely relinquishing ownership.
4. If a worker crashes or exceeds its lease, `WORKER_MAINTENANCE` reclaims the job and bumps `claim_generation`.
5. Delayed writes from the stale worker carrying the old `claim_generation` are rejected (fencing).

> **Important boundary:** AgentGuard does **not** claim universal exactly-once execution across arbitrary external providers. Instead, it prevents accidental duplicate calls through idempotency separation, hard timeouts, fail-closed `UNKNOWN` handling, and conservative adapter capabilities.
