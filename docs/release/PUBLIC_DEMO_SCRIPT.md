# AgentGuard — Public Technical Demo Script (5–8 Minutes)

A reproducible walkthrough showcasing AgentGuard's core question:
**"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"**

> All scenarios use synthetic data and the deterministic loopback Stripe-compatible provider (`examples/local_stripe_provider/`). No real payment credentials or live charges are involved.

## Automated Companion Proof

Every scenario below is already backed by real PostgreSQL 16 + subprocess-isolation tests you can run live before or after narrating:

```powershell
uv run --no-sync pytest tests/integration/test_week8_e2e_stripe_scenarios.py tests/integration/test_worker_db.py tests/security/test_idempotency_security.py -v
```

For full interactive PowerShell commands with the local loopback Stripe provider, see [docs/week8-end-to-end-demo-guide.md](../week8-end-to-end-demo-guide.md).

---

## Opening (0:00–0:45)
- **Say:** "AgentGuard is not a chatbot or orchestration framework. Existing AI agents decide *what* to propose; AgentGuard sits in front of sensitive actions to validate before execution, verify after execution, and recover intelligently when something fails midway."
- **Show:** Overview dashboard (`/`) highlighting separate **Failed (`Confirmed failure`)** and **Unknown (`Ambiguous — NOT failed`)** counters.

---

## Scenario 1 — Successful Refund (0:45–2:00)
- **Agent requests:** `payment.refund` via `AgentGuardClient.actions.submit()` with caller idempotency key `demo-refund-001` and `requested_payload` containing `order_id`, `amount`, `currency`, and exactly one synthetic target (`payment_intent_id` or `charge_id`).
- **AgentGuard evaluates:** Safety payload checks → immutable active policy (`REQUIRE_APPROVAL`) → deterministic risk score → human approval (`APPROVED`).
- **What happens internally:** Execution Controller Phase 1 persists `Execution(EXECUTING)` + `ExecutionAttempt(STARTED, #1)` with internal key `ag_exec_...` and commits (zero DB locks held). Phase 2 invokes `StripeRefundTestAdapter` inside an isolated subprocess against `LocalStripeProvider`. Phase 3 records `external_reference`, and `OutcomeVerificationService` compares provider state against internal expected state.
- **Developer sees:** `ActionRequest = COMPLETED`, `Execution = SUCCEEDED`, verification outcome = `VERIFIED`, 1 provider refund, full audit trail (`execution.verified`).
- **Why it matters:** Optimistic HTTP responses are never trusted blindly — outcome verification confirms the actual external state.

## Scenario 2 — Duplicate Request (2:00–3:00)
- **Agent requests:** Submits the exact same refund request again using the **same** `Idempotency-Key` (`demo-refund-001`).
- **AgentGuard evaluates:** Uniqueness check on `(agent_id, idempotency_key)` plus payload fingerprint check.
- **What happens internally:** Matching replay returns the existing action without creating a new `Execution` or calling the provider. Mismatched payload with the same key returns `409` (`AgentGuardIdempotencyConflictError`). *(Note: distinct caller idempotency keys intentionally create distinct logical actions — documented API boundary.)*
- **Developer sees:** Existing action/execution returned (or `409` on payload mismatch); provider refund count stays `1`.
- **Why it matters:** Safe retries from agent loops or flaky clients never trigger duplicate refunds.

## Scenario 3 — Ambiguous Timeout with Known Reference (3:00–4:30)
- **Agent requests:** Approved refund where `LocalStripeProvider` commits the refund but stalls past `EXECUTION_TIMEOUT_SECONDS`.
- **AgentGuard evaluates:** Subprocess runner enforces hard timeout and kills the child process cleanly.
- **What happens internally:** Phase 3 writes `ExecutionAttempt = TIMEOUT` and `Execution = UNKNOWN` (never `FAILED`). `FailureDiagnosisService` classifies `NETWORK_TIMEOUT` / `POTENTIALLY_EXECUTED` and recommends `RECONCILE`. `ReconciliationService` queries the provider using the recorded `external_reference`.
- **Developer sees:** Dashboard displays explicit amber banner: *"Outcome UNKNOWN — NOT confirmed FAILED."* After reconciliation, true state resolves to `SUCCEEDED` + `VERIFIED` with `0` extra refunds.
- **Why it matters:** A naive retry loop would have refunded the customer twice; AgentGuard reconciles first.

## Scenario 4 — Unknown Provider Reference (4:30–5:45)
- **Agent requests:** Approved refund where the initial `POST` response is lost before AgentGuard receives a provider refund ID (`external_reference = NULL`).
- **AgentGuard evaluates:** `StripeRefundTestAdapter` explicitly declares `supports_authoritative_absence = False` and `supports_retry_after_absent = False`.
- **What happens internally:** AgentGuard never invents a reference, never assumes failure, and cannot prove the refund did not occur. Reconciliation records `INDETERMINATE` and escalates (`ESCALATED`) for human review instead of consuming a retry.
- **Developer sees:** `Provider Reference: Not confirmed`, `UNKNOWN` state preserved, `ESCALATED` recovery decision recorded with redacted evidence in Audit Logs.
- **Why it matters:** Eliminates silent "guessed" retries when providers cannot prove absence.

## Scenario 5 — Worker Crash Recovery (5:45–7:00)
- **Trigger:** Background worker holding a job lease is terminated (`SIGKILL` / `SIGTERM`) mid-processing. *(Note: the default `MockExecutionAdapter` returns `SUCCEEDED` immediately; use `examples/local_stripe_provider/` timeout mode or `tests/integration/test_week8_e2e_stripe_scenarios.py` to reproduce Scenarios 3–4 deterministically, and `tests/integration/test_worker_db.py` for lease reclaim/fencing.)*
- **What happens internally:** Active `WORKER_MAINTENANCE` job detects expired leases, increments `claim_generation`, and reclaims the job for another healthy worker. Any delayed write from the stale worker carrying the old `claim_generation` is rejected (fencing). Graceful `SIGTERM` drains active jobs via an async-signal-safe handler and exits `0` without falsely marking unfinished jobs completed.
- **Developer sees:** Structured logs with `worker_id`, `claim_generation`, `stale_owner_rejections`, and internal `:9101/metrics` counters (`agentguard_worker_heartbeat_unix_seconds`, `agentguard_worker_jobs_by_status`).
- **Why it matters:** Workers can restart or scale horizontally without corrupting recovery state or executing stale jobs twice.

---

## Closing (7:00–7:30)
- Show **Audit Logs** (`/audit-logs`) confirming append-only chronology across `AGENT`, `POLICY_ENGINE`, `SYSTEM`, `HUMAN`, and `RECOVERY_ENGINE` actors with redacted metadata.
- Remind viewers of the honest boundary: **`RC1-READY`, not `PRODUCTION-READY`**, and point to [docs/QUICKSTART.md](../QUICKSTART.md) and [POST_RC1_ROADMAP.md](POST_RC1_ROADMAP.md).
