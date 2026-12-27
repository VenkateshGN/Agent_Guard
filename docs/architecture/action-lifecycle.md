# Action Lifecycle & Sequence Diagram

This sequence illustrates the complete lifecycle of a protected action in AgentGuard, contrasting the **happy path** (provider succeeds and outcome is verified) against an **ambiguous timeout path** (provider call times out after possibly committing a side effect).

## End-to-End Lifecycle Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Agent as External AI Agent / SDK
    participant API as FastAPI Gateway & Auth
    participant Gov as Safety / Policy / Risk
    participant Appr as Human Approval Manager
    participant Exec as ExecutionController (3-Phase)
    participant Iso as Subprocess Runner & Adapter
    participant Prov as External Provider
    participant Ver as VerificationService
    participant Diag as Diagnosis & Recovery Engine
    participant Wrk as Background Worker
    participant DB as PostgreSQL & AuditRepo

    Note over Agent,DB: 1–2. Intake, Authentication & Idempotency
    Agent->>API: POST /api/v1/actions (Bearer ag_..., Idempotency-Key)
    API->>API: Verify HMAC key + Redis rate limit (financial scope fails closed)
    API->>DB: Insert ActionRequest (RECEIVED) + AuditEvent
    API-->>Agent: 201 Created (or idempotent replay)

    Note over API,Gov: 3–4. Deterministic Evaluation
    Agent->>API: POST /api/v1/actions/{id}/evaluate
    API->>Gov: SafetyEngine -> PolicyEvaluator -> RiskScorer
    Gov->>DB: Persist RiskAssessment + policy snapshot + AuditEvent

    Note over Gov,Appr: 5. Human Approval (when REQUIRE_APPROVAL / risk threshold)
    alt Approval Required
        Gov->>DB: ActionRequest -> AWAITING_APPROVAL, Approval -> PENDING
        Appr->>DB: Reviewer approves (POST /api/v1/approvals/{id}/approve)
        DB-->>Appr: ActionRequest -> APPROVED
    else Auto-Approved by Policy & Risk
        Gov->>DB: ActionRequest -> APPROVED
    end

    Note over Exec,Prov: 6–7. Controlled 3-Phase Execution (No DB lock during provider I/O)
    Agent->>API: POST /api/v1/actions/{id}/execute
    Exec->>DB: Phase 1: ActionRequest=EXECUTING, Execution=EXECUTING, Attempt=STARTED
    Exec->>Iso: Phase 2: Dispatch via IPC (stable executions.idempotency_key)
    Iso->>Prov: POST provider endpoint (follow_redirects=False)

    alt Happy Path: Provider Confirms Success
        Prov-->>Iso: 200 OK (refund_id, status=succeeded)
        Iso-->>Exec: AdapterResult(SUCCEEDED, external_reference)
        Exec->>DB: Phase 3: Attempt=SUCCEEDED, Execution=SUCCEEDED, Action=COMPLETED
        Note over Ver,Prov: 8. Post-Execution Outcome Verification
        API->>Ver: POST /api/v1/executions/{id}/verify
        Ver->>Prov: GET /v1/refunds/{external_reference}
        Prov-->>Ver: 200 OK (matching amount, currency, target)
        Ver->>DB: Stamp Execution.verified_at + AuditEvent (VERIFIED)
    else Ambiguous Path: Timeout / Lost Response / Crash
        Prov--xIso: Hard timeout / network drop (side effect MAY have committed!)
        Iso->>Iso: Terminate & reap subprocess
        Iso-->>Exec: AdapterResult(TIMEOUT or UNKNOWN)
        Exec->>DB: Phase 3: Attempt=TIMEOUT/UNKNOWN, Execution=UNKNOWN, Action=EXECUTING
        Note over Diag,DB: 9–10. Diagnosis & Recovery Decision (Read-only then Governed)
        API->>Diag: GET /api/v1/executions/{id}/diagnosis
        Diag-->>API: POTENTIALLY_EXECUTED / NETWORK_TIMEOUT (never auto-retries)
        API->>Diag: POST /api/v1/executions/{execution_id}/recovery-decisions
        Diag->>DB: RecoveryDecision (RECONCILE or ESCALATE; never blind RETRY)
        Note over Wrk,Prov: 11. Asynchronous Reconciliation
        Wrk->>DB: Claim UNKNOWN_EXECUTION_RECONCILIATION job (SKIP LOCKED)
        Wrk->>Prov: GET /v1/refunds/{external_reference} (if reference is known)
        alt Known Reference Confirmed Succeeded or Failed
            Prov-->>Wrk: Settled provider status
            Wrk->>DB: Resolve Execution (SUCCEEDED/FAILED) + complete linked decision
        else Reference Unknown (NULL) or Provider Indeterminate
            Wrk->>DB: Keep UNKNOWN with backoff until max_attempts -> ESCALATED
        end
    end

    Note over API,DB: 12. Audit & Dashboard Observability
    API->>DB: Query /api/v1/dashboard/* (scoped, paginated)
    DB-->>API: Sanitized allowlist DTOs & chronological timeline
```

## Key Lifecycle Invariants

1. **Three-phase execution boundary:** Database row locks (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) are committed in Phase 1 before invoking the external adapter in Phase 2, and re-acquired in Phase 3 to persist the final outcome and audit event atomically.
2. **Caller vs. internal idempotency:** External agents send a caller `Idempotency-Key` to `POST /api/v1/actions`. AgentGuard derives a separate internal `executions.idempotency_key` that is passed to providers as `Idempotency-Key` and never returned to callers or exposed in dashboard/diagnosis responses.
3. **Timeout ≠ Failure:** When a subprocess times out or a network error occurs, `ExecutionAttempt.status` becomes `TIMEOUT` (or `UNKNOWN`), `Execution.status` stays `UNKNOWN` with `completed_at = NULL`, and `ActionRequest.status` remains `EXECUTING` so no blind duplicate call can occur.
4. **Attempt-scoped reconciliation evidence:** Reconciliation outcomes (`execution.reconciliation_absent`, `execution.reconciled_failed`) are bound to the specific reconciled attempt; stale evidence from an earlier attempt cannot authorize a retry after a newer ambiguous attempt.
5. **Conservative Stripe handling:** Because `StripeRefundTestAdapter` sets `supports_authoritative_absence = False` and `supports_retry_after_absent = False`, a lost `POST /v1/refunds` response with `external_reference = NULL` always returns `INDETERMINATE` and escalates after `reconciliation_max_attempts`.
6. **Human/deterministic governance:** Neither diagnosis nor any LLM component can bypass policy `DENY`, risk thresholds, adapter capability flags, or human approval requirements.
