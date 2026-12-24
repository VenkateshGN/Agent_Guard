# AgentGuard — Week 5 Step 5E: Recovery Decision Service

> Documents the **implemented** Week 5 Step 5E Recovery Decision Service (`app/modules/recovery/service.py`, `repository.py`, `snapshots.py`, `router.py`). No background workers, schedulers, compensation execution, or LLM logic are implemented.

## 1. Architecture & Lifecycle

```text
Agent POST /api/v1/executions/{id}/recovery-decisions
  └─► FailureDiagnosisService (read-only)
        └─► RecoveryPolicyEvaluator (read-only)
              ├─ INELIGIBLE ──────────────► 409 RECOVERY_STRATEGY_INELIGIBLE (no row created)
              ├─ AUTO_APPROVE_ELIGIBLE ──► RecoveryDecision:
              │     ├─ NO_ACTION ─────────► EXECUTED (terminal, decided_by="recovery-engine", no attempt)
              │     └─ RETRY/RECONCILE/WAIT/ESCALATE ► APPROVED (decided_by="recovery-engine")
              └─ HUMAN_APPROVAL_REQUIRED ─► PENDING (decided_by=NULL, decided_at=NULL)
                                              ├─ reviewer /approve ► APPROVED
                                              ├─ reviewer /deny    ► DENIED (terminal)
                                              └─ reviewer /cancel  ► CANCELLED (terminal)

APPROVED (reviewer /execute):
  ├─ RETRY      ► Phase 1 (EXECUTING + Attempt N+1 STARTED; decision stays APPROVED)
  │               Phase 2 (adapter.execute outside DB TX with internal idempotency_key)
  │               Phase 3:
  │                 ├─ SUCCEEDED / FAILED  ► decision = EXECUTED (+ audit)
  │                 └─ TIMEOUT / UNKNOWN   ► decision stays APPROVED (+ recovery.execution_ambiguous)
  ├─ RECONCILE  ► Week 4 ReconciliationService.reconcile_execution()
  │                 ├─ Backoff/Active Lease ► 409 (decision stays APPROVED)
  │                 └─ Cycle Completed      ► decision = EXECUTED (even if business outcome is FAILED)
  ├─ NO_ACTION  ► decision = EXECUTED (zero ExecutionAttempt created)
  ├─ WAIT       ► 409 WAIT_DECISION_NOT_EXECUTABLE (stays active)
  ├─ ESCALATE   ► 409 ESCALATE_NO_EXTERNAL_EXECUTION (operator intervention)
  └─ COMPENSATE ► 409 COMPENSATION_UNSUPPORTED (record-only; no adapter capability)
```

---

## 2. Immutable Eligibility Snapshot

Stored in `RecoveryDecision.details` (`snapshot_version = 1`) at creation time:
`diagnosis_category`, `diagnosis_certainty`, `diagnosis_severity`, `basis_attempt_id`, `basis_attempt_number`, `previous_completed_at`, `backoff_seconds`, `earliest_retry_at`, `max_total_attempts`, `current_attempt_count`, `policy_effect`, `risk_level`, `is_financial`, `requires_human_approval`, `automatic_approval_eligible`, `required_adapter_capabilities`, `verified_adapter_capabilities`, `eligibility_reason_codes`, `created_at`.

Post-insert immutability: `details`, `reason`, `recovery_action`, `execution_id`, and `execution_attempt_id` are never modified. Only `status`, `decided_by`, `decided_at`, and `updated_at` change.

---

## 3. Concurrency & Lock Ordering

- **Canonical lock order:** `ActionRequest → Approval → Execution → ExecutionAttempt → RecoveryDecision`.
- **Active uniqueness:** PostgreSQL partial unique index `uq_recovery_decisions_one_active_per_execution` (`WHERE status IN ('PENDING', 'APPROVED')`) enforces at most one active decision per execution. Concurrent collisions roll back atomically and return `409 ACTIVE_RECOVERY_DECISION_EXISTS`.
- **No DB locks during external I/O:** Phase 2 `adapter.execute()` and delegated `ReconciliationService` calls run outside held row locks.

---

## 4. API Endpoints

| Method | Path | Auth | Behavior |
|---|---|---|---|
| `POST` | `/api/v1/executions/{execution_id}/recovery-decisions` | Agent Bearer (own) | Creates decision (never executes recovery) |
| `GET` | `/api/v1/executions/{execution_id}/recovery-decisions` | Agent (own) or Reviewer | Lists sanitized decisions |
| `GET` | `/api/v1/recovery-decisions/{decision_id}` | Agent (own) or Reviewer | Reads one sanitized decision |
| `POST` | `/api/v1/recovery-decisions/{decision_id}/approve` | Reviewer only | `PENDING → APPROVED` |
| `POST` | `/api/v1/recovery-decisions/{decision_id}/deny` | Reviewer only | `PENDING → DENIED` |
| `POST` | `/api/v1/recovery-decisions/{decision_id}/cancel` | Reviewer only | `PENDING\|APPROVED → CANCELLED` |
| `POST` | `/api/v1/recovery-decisions/{decision_id}/execute` | Reviewer only | Controlled execution / delegation |

Agent Bearer requests to reviewer-only mutation endpoints return `401 INVALID_REVIEWER_CREDENTIALS`. Unconfigured `REVIEWER_API_KEY` fails closed with `503 REVIEWER_AUTH_NOT_CONFIGURED`. Cross-agent reads/creates return `404`. Full `details` snapshots, `idempotency_key`, raw payloads, and credentials are never returned.

---

## 5. Audit Events

Append-only `AuditEvent` types emitted atomically with mutations:
- `recovery.decision_created`
- `recovery.decision_auto_approved`
- `recovery.decision_approved`
- `recovery.decision_denied`
- `recovery.decision_cancelled`
- `recovery.execution_authorized`
- `recovery.decision_executed`
- `recovery.execution_ambiguous`
- `recovery.decision_escalated`

---

## 6. Known Limitations

- Shared-key reviewer authentication (`X-Reviewer-Key` + `X-Reviewer-ID`) remains an MVP control.
- `COMPENSATE` remains record-only and unexecutable until adapters declare explicit compensation capabilities.
- `WAIT` has no background scheduler/worker in Step 5E.
- If a process crashes after retry Phase 1, the attempt remains `STARTED` and the decision remains `APPROVED`; Week 4 stale-attempt detection and reconciliation recover the execution safely.
