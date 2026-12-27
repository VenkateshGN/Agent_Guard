# AgentGuard — Week 8 Step 8A: End-to-End Demo Architecture

**Status:** Complete & Merged into `master` via PR #1 (`f12d11bb3cf5e7477c1493cd26f05a35752e10b2`); backend regression verified at `577 passed, 1 skipped` (opt-in live Stripe Test Mode)  
**Feature branch (preserved):** `week8-e2e-showcase` at `d6452510ce69ad6f6db6382e7e5d2a7c7be56429` (branched from Week 7 `master` checkpoint `90789d4dc33d0da2ea0ebaf3cfb2d6581945ab0f`)  
**Alembic head:** `d7f2a9c4b1e8` (12 PostgreSQL tables — zero schema changes in Week 8)

---

## 1. Objective & Product Positioning

AgentGuard answers one central question:

> **"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"**

This architecture defines a reproducible, end-to-end showcase proving the full AgentGuard middleware lifecycle using an external LangGraph refund agent without duplicating any existing backend engine, bypassing authentication/policy/approval checks, or introducing new infrastructure:

```text
External LangGraph Refund Agent
  → AgentGuard Python SDK (sdk/python/agentguard/)
  → Agent Authentication (Bearer API key + HMAC-SHA256)
  → Action Submission (POST /api/v1/actions + Idempotency-Key)
  → Safety -> Policy -> Risk Evaluation (POST /api/v1/actions/{id}/evaluate)
  → Human Approval (POST /api/v1/approvals/{id}/approve)
  → Controlled Execution (POST /api/v1/actions/{id}/execute, 3-phase TX)
  → Isolated Subprocess Worker (app/modules/execution/isolation/)
  → StripeRefundTestAdapter (Test Mode protocol -> deterministic local HTTP server)
  → Outcome Verification (POST /api/v1/executions/{id}/verify)
  → Failure Diagnosis (GET /api/v1/executions/{id}/diagnosis)
  → Recovery Decision (POST /api/v1/executions/{id}/recovery-decisions)
  → Durable Background Worker Reconciliation (background_jobs -> ReconciliationService)
  → Append-Only Audit Trail (audit_events)
  → React + TypeScript Dashboard (/api/v1/dashboard/*)
```

---

## 2. Repository Inspection & Architecture Findings

Direct inspection of the Week 7 baseline (`90789d4`) confirmed the existing reusable components and surfaced four concrete integration findings that Week 8 Steps 8B–8D must address cleanly:

### 2.1 Reusable Existing Components

| Layer | Existing Path | Reused Role in Week 8 |
| --- | --- | --- |
| Python SDK | `sdk/python/agentguard/` (`AgentGuardClient`, `ActionsResource`, `ExecutionsResource`, `RecoveryResource`) | External agent HTTP client; zero backend logic duplication; never blindly retries `POST` |
| LangGraph integration | `integrations/langgraph/` (`ProtectedTool`, `build_agentguard_graph`, `AgentGuardGraphState`) | Enforces that no local business callable or credential enters LangGraph state |
| Agent CLI | `app/cli.py` (`create-agent`, `issue-key`, `revoke-key`) | Securely provisions demo agent + peppered HMAC-SHA256 API key |
| Gateway & Evaluation | `app/modules/gateway/`, `app/modules/safety/`, `app/modules/policy/`, `app/modules/risk/`, `app/modules/evaluation/` | Action intake, idempotent replay, structural safety (`payment.refund` spec), policy rules, risk scoring |
| Human Approvals | `app/modules/approvals/` | Reviewer-only approval listing, approve/reject, expiration |
| Execution Controller | `app/modules/execution/service.py`, `outcomes.py`, `expected_state.py`, `verification.py`, `reconciliation.py`, `recovery.py` | 3-phase TX execution, independent state verification, lease-protected reconciliation, stale-attempt sweep |
| Subprocess Isolation | `app/modules/execution/isolation/` (`runner.py`, `worker.py`, `protocol.py`) | Hard wall-clock deadline, bounded pipes, minimal env allowlist, process-tree kill |
| Stripe Adapter | `app/modules/execution/adapters/stripe_refund.py`, `registry.py` | Test-mode-only `StripeRefundTestAdapter` supporting `payment.refund` (`POST /v1/refunds`, `GET /v1/refunds/{id}`) |
| Failure Diagnosis | `app/modules/diagnosis/` (`classifier.py`, `analyzer.py`, `evidence.py`, `service.py`) | Deterministic evidence-based classification (`TIMEOUT` -> `NETWORK_TIMEOUT` / `POTENTIALLY_EXECUTED`) |
| Recovery Engine | `app/modules/recovery/` (`policy_evaluator.py`, `eligibility.py`, `snapshots.py`, `service.py`) | Deterministic strategy selection (`RECONCILE` for `UNKNOWN`), financial human-approval gates, immutable snapshots |
| Durable Worker | `app/workers/` (`runner.py`, `scheduler.py`, `job_handlers.py`, `job_claim.py`, `main.py`) | PostgreSQL `SKIP LOCKED` job queue with 5 allowlisted job types |
| Failure Injection | `tests/integration/failure_injection.py` | Reference deterministic fault-injection patterns and DB invariant assertions |
| Dashboard Backend | `app/modules/dashboard/` | Read-only reviewer-authenticated REST APIs with strict DTO allowlists |
| React Dashboard | `frontend/src/` | Administrative UI (Overview, Agents, Actions, Approvals, Executions, ExecutionDetails, Recovery, AuditLogs) |

### 2.2 Integration Findings Identified (to resolve in Steps 8C–8D)

1. **API Router Adapter Registry Mismatch (Critical — fix in Step 8C):**
   - `app/workers/runner.py:60` correctly calls `build_adapter_registry(settings)`, which activates `StripeRefundTestAdapter` for `payment.refund` and removes `payment.refund` from `MockExecutionAdapter` when `STRIPE_REFUND_ADAPTER_ENABLED=true`.
   - However, `app/modules/execution/router.py:56-59` instantiates `ExecutionService()`, `OutcomeVerificationService()`, `StaleAttemptDetector()`, and `ReconciliationService()` at import time **without** passing `adapter_registry` or `settings` — silently falling back to `DEFAULT_ADAPTER_REGISTRY` (mock-only).
   - Likewise, `app/modules/recovery/router.py:47` instantiates `RecoveryDecisionService()` at import time with default `DEFAULT_ADAPTER_REGISTRY`.
   - **Resolution (Step 8C):** Wire a small settings-driven registry resolver into the execution and recovery routers (reusing `build_adapter_registry(get_settings())` without duplicating services) so the API process and background worker always resolve the exact same adapter for `payment.refund`.

2. **Honest Stripe Reconciliation Capability Boundary (Design constraint — preserve strictly):**
   - `StripeRefundTestAdapter.capabilities` advertises:
     - `supports_outcome_lookup = True`
     - `supports_authoritative_absence = False`
     - `supports_retry_after_absent = False`
     - `supports_retry_after_failed = False`
     - `supports_outcome_verification = True`
   - `StripeRefundTestAdapter.reconcile()` looks up `GET /v1/refunds/{external_reference}` **only** when `external_reference` matches `^re_[A-Za-z0-9_]{6,120}$`. If `external_reference` is `None`, it **returns `ReconciliationOutcome.INDETERMINATE`** (it never fabricates `SUCCEEDED` or `ABSENT`).
   - **Consequence for Step 8C:** Do **not** alter `AdapterCapabilities` flags. Demonstrate **both** real-world behaviors honestly:
     - **Scenario B1 (Ambiguous outcome with persisted `re_...` reference):** Provider creates the refund and returns `pending` (or a reference is recorded prior to downstream timeout/unavailability); execution transitions to `UNKNOWN` (via timeout/unavailable or stale-attempt handling), diagnosis classifies `POTENTIALLY_EXECUTED`, recovery selects `RECONCILE`, background worker runs `UNKNOWN_EXECUTION_RECONCILIATION`, `GET /v1/refunds/{re_...}` confirms `succeeded`, reconciliation transitions `Execution` to `SUCCEEDED` (`verified_at = NULL`) and `ActionRequest` to `COMPLETED`, and subsequent `verify()` sets `verified_at`.
     - **Scenario B2 (True hard subprocess timeout before response returns):** Provider creates **exactly one** refund record and hangs past `execution_timeout_seconds`. `SubprocessExecutionRunner` kills the child process (`HardExecutionTimeout`), recording `ExecutionAttempt.TIMEOUT`, `Execution.UNKNOWN`, `external_reference = NULL`. Diagnosis returns `NETWORK_TIMEOUT` + `POTENTIALLY_EXECUTED` (`may_have_executed = True`, Rule 4 `attempt_timeout`). Recovery proposes `RECONCILE` (never `RETRY`). Background worker runs reconciliation, adapter honestly returns `INDETERMINATE`, preserving `UNKNOWN` (and escalating to `ESCALATED` after `reconciliation_max_attempts`). Provider side-effect count stays `1`; blind retries stay `0`.

3. **Dashboard Pre-Execution Timeline Gap (UX — fix in Step 8D):**
   - `app/modules/dashboard/repository.py:487` loads `audit_events` for `GET /api/v1/dashboard/executions/{execution_id}` filtered to `AuditEvent.execution_id == execution_id` ordered `DESC` (newest first). Pre-execution events (`action.received`, `action.evaluated`, `approval.requested`, `approval.approved`) have `execution_id = NULL` and are attached to `GET /api/v1/dashboard/actions/{action_id}`.
   - **Resolution (Step 8D):** Fetch `getActionDetail(execution.action_id)` alongside `getExecutionDetail(execution_id)` in `ExecutionDetails.tsx`, deduplicate by event `id`, and render a single chronological (`ASC`) lifecycle timeline — zero backend schema or API changes required. Also refine `StatusBadge` / legend so `TIMEOUT`, `UNKNOWN`, `INDETERMINATE`, `FAILED`, `SUCCEEDED`, `VERIFIED`, and `DISCREPANCY` are unmistakably distinct, and update the stale `"Step 6D"` text in `frontend/src/pages/Recovery.tsx`.

4. **Demo Policy & Permission Provisioning:**
   - `app/cli.py` provisions `Agent` + `AgentAPIKey` cleanly, and there is intentionally **no** public registration or policy-write endpoint.
   - For the reproducible demo, Step 8B/8E will provide a dev/test-only idempotent seeding helper (or documented SQL using existing ORM models) that inserts the demo `AgentPermission` (`payment.refund`) and `Policy` (`REQUIRE_APPROVAL` for `payment.refund` in `development`) without adding any public API endpoint.

---

## 3. Component Architecture

```text
+-----------------------------------------------------------------------+
| External Zone (Untrusted Caller — NO Stripe Key, NO DB Credentials)   |
|                                                                       |
|  examples/langgraph_refund_agent/                                     |
|    - LangGraph StateGraph (reuses integrations/langgraph/)            |
|    - AgentGuardClient (reuses sdk/python/agentguard/)                 |
|    - Env: AGENTGUARD_BASE_URL, AGENTGUARD_API_KEY                     |
+-------------------------------+---------------------------------------+
                                | HTTPS/HTTP (Agent Bearer API key)
                                v
+-----------------------------------------------------------------------+
| AgentGuard Control Plane (FastAPI Modular Monolith)                   |
|                                                                       |
|  /api/v1/actions, /evaluate, /execute   (Agent Bearer auth)           |
|  /api/v1/executions/{id}/diagnosis      (Agent-own OR Reviewer RBAC)  |
|  /api/v1/executions/{id}/recovery-decisions (POST: Agent; GET: both)  |
|  /api/v1/approvals/*                    (Reviewer auth + RBAC)        |
|  /api/v1/executions/{id}/verify|reconcile (Reviewer auth + RBAC)      |
|  /api/v1/dashboard/*                    (Reviewer auth + read-only)   |
|                                                                       |
|  Modules: gateway -> safety -> policy -> risk -> evaluation           |
|           approvals -> execution -> diagnosis -> recovery -> audit    |
+-------+-------------------------+--------------------------+----------+
        |                         |                          |
        v                         v                          v
+---------------+       +------------------+       +--------------------+
| PostgreSQL 16 |       | Redis 7          |       | Subprocess Worker  |
| (12 tables,   |       | (Distributed     |       | (isolation/runner  |
| source of     |       | Lua fixed-window |       | -> worker.py)      |
| truth + jobs) |       | rate limiting)   |       | Minimal env + ONLY |
+-------+-------+       +------------------+       | STRIPE_TEST_* vars |
        ^                                          +---------+----------+
        | SKIP LOCKED claim/lease                            |
+-------+----------------------------------+                 | HTTP(S)
| Background Worker (app.workers.main)     |                 | zero auto-retry
| - STALE_EXECUTION_SCAN                   |                 | Idempotency-Key
| - UNKNOWN_EXECUTION_RECONCILIATION       +-----------------+
| - APPROVAL_EXPIRATION                    |                 v
| - WAIT_RECOVERY                          |       +--------------------+
| - WORKER_MAINTENANCE                     |       | Local Stripe-      |
+------------------------------------------+       | Compatible Test    |
                                                   | Provider (Step 8C) |
+------------------------------------------+       | (or Stripe Test    |
| React + TypeScript Dashboard (Vite)      |       |  Mode when opted   |
| - Reads /api/v1/dashboard/*              |       |  in manually)      |
| - No secrets in localStorage/sessionStor |       +--------------------+
+------------------------------------------+
```

---

## 4. End-to-End Sequence Diagrams

### 4.1 Scenario A — Successful Sensitive Refund

```mermaid
sequenceDiagram
    participant AG as LangGraph Refund Agent
    participant SDK as AgentGuard Python SDK
    participant API as AgentGuard FastAPI
    participant DB as PostgreSQL 16
    participant REV as Human Reviewer
    participant ISO as Isolated Subprocess Worker
    participant STRIPE as Local Stripe Test Provider
    participant UI as React Dashboard

    AG->>SDK: submit refund (payment.refund, caller Idempotency-Key)
    SDK->>API: POST /api/v1/actions (Bearer ag_dev_...)
    API->>DB: Insert ActionRequest (RECEIVED) + audit action.received
    API-->>SDK: 201 Created (action_id, correlation_id)

    AG->>SDK: evaluate(action_id)
    SDK->>API: POST /api/v1/actions/{id}/evaluate
    API->>DB: Safety -> Policy (REQUIRE_APPROVAL) -> Risk -> Approval (PENDING)
    API-->>SDK: 200 OK (status=AWAITING_APPROVAL, approval_id)

    REV->>API: POST /api/v1/approvals/{approval_id}/approve
    API->>DB: Lock ActionRequest + Approval -> APPROVED + audit approval.approved
    API-->>REV: 200 OK (status=APPROVED)

    AG->>SDK: execute(action_id)
    SDK->>API: POST /api/v1/actions/{id}/execute
    API->>DB: Phase 1 TX: Execution (EXECUTING, internal ag_exec_...), Attempt #1 (STARTED)
    API->>ISO: Phase 2 (no DB TX): IPC JSON + scoped STRIPE_TEST_* env
    ISO->>STRIPE: POST /v1/refunds (Idempotency-Key: ag_exec_...)
    STRIPE-->>ISO: 200 OK (id=re_..., status=succeeded) [side_effect_count=1]
    ISO-->>API: AdapterResult(SUCCEEDED, external_reference=re_...)
    API->>DB: Phase 3 TX: Execution (SUCCEEDED, verified_at=NULL), Action (COMPLETED), Attempt #1 (SUCCEEDED)
    API-->>SDK: 200 OK (execution_id, status=SUCCEEDED, external_reference=re_...)

    REV->>API: POST /api/v1/executions/{id}/verify
    API->>STRIPE: GET /v1/refunds/{re_...}
    STRIPE-->>API: 200 OK (status=succeeded, amount, currency, order_id)
    API->>DB: Set Execution.verified_at + audit execution.verified
    API-->>REV: 200 OK (outcome=VERIFIED)

    REV->>UI: Inspect Action, Execution Timeline & Audit Logs
    UI->>API: GET /api/v1/dashboard/executions/{id} & /actions/{action_id}
    API-->>UI: Sanitized lifecycle view (SUCCEEDED + VERIFIED, 1 attempt)
```

### 4.2 Scenario B — Ambiguous Timeout, Diagnosis, Recovery & Background Reconciliation

```mermaid
sequenceDiagram
    participant AG as LangGraph Refund Agent
    participant API as AgentGuard FastAPI
    participant DB as PostgreSQL 16
    participant REV as Human Reviewer
    participant ISO as Isolated Subprocess Worker
    participant STRIPE as Local Stripe Test Provider
    participant WRK as Background Worker
    participant UI as React Dashboard

    Note over AG,REV: Submit -> Evaluate -> Human Approve (same as Scenario A)

    AG->>API: POST /api/v1/actions/{id}/execute
    API->>DB: Phase 1 TX: Execution (EXECUTING, idempotency_key=ag_exec_...), Attempt #1 (STARTED)
    API->>ISO: Phase 2 (no DB TX): hard deadline enforced by parent
    ISO->>STRIPE: POST /v1/refunds (Idempotency-Key: ag_exec_...)
    STRIPE->>STRIPE: Creates refund re_... [side_effect_count=1]
    Note over ISO,STRIPE: Provider hangs or drops response past deadline
    ISO--xISO: Parent terminates child process (HardExecutionTimeout)
    ISO-->>API: AdapterResult(TIMEOUT, HardExecutionTimeout)
    API->>DB: Phase 3 TX: Execution (UNKNOWN), Action (EXECUTING), Attempt #1 (TIMEOUT)
    API-->>AG: 200 OK (status=UNKNOWN, never FAILED)

    AG->>API: GET /api/v1/executions/{id}/diagnosis
    API->>DB: Read sanitized evidence (Rule 4: attempt_timeout)
    API-->>AG: NETWORK_TIMEOUT / HIGH / POTENTIALLY_EXECUTED (may_have_executed=true)

    AG->>API: POST /api/v1/executions/{id}/recovery-decisions
    API->>DB: RecoveryPolicyEvaluator -> RecoveryDecision (RECONCILE, never RETRY)
    API-->>AG: 201 Created (recovery_action=RECONCILE)

    WRK->>DB: DurableScheduler enqueues UNKNOWN_EXECUTION_RECONCILIATION (dedup recon:{id})
    WRK->>DB: Claim job via SELECT ... FOR UPDATE SKIP LOCKED
    WRK->>DB: Reconciliation Phase 1 TX: Execution -> RECONCILING + claim_token audit
    WRK->>STRIPE: Reconciliation Phase 2: GET /v1/refunds/{re_...} (when known)
    alt Case B1: external_reference known & provider returns succeeded
        STRIPE-->>WRK: 200 OK (status=succeeded)
        WRK->>DB: Phase 3 TX: Execution -> SUCCEEDED (verified_at=NULL), Action -> COMPLETED
        REV->>API: POST /api/v1/executions/{id}/verify
        API->>STRIPE: GET /v1/refunds/{re_...}
        STRIPE-->>API: 200 OK (matches amount/currency/order_id)
        API->>DB: Set verified_at + audit execution.verified
    else Case B2: external_reference is NULL (response lost before ID persisted)
        Note over WRK,STRIPE: No GET without re_...; supports_authoritative_absence=false
        WRK->>DB: Phase 3 TX: INDETERMINATE -> stays UNKNOWN (backoff), then ESCALATED after max attempts
    end

    REV->>UI: Inspect ExecutionDetails Timeline
    Note over UI: Shows UNKNOWN != FAILED, side_effect_count=1, 0 blind retries
```

---

## 5. Request/Response & Authentication Flows

### 5.1 Agent-Facing REST Endpoints (Bearer API Key)

Header: `Authorization: Bearer ag_<env>_<random>` (verified via prefix candidate lookup + peppered HMAC-SHA256 + `hmac.compare_digest()`).

| Method & Path | Purpose | Key Headers / Contracts |
| --- | --- | --- |
| `GET /api/v1/agents/me` | Verify agent identity & environment | Returns sanitized agent metadata |
| `POST /api/v1/actions` | Submit action request (`RECEIVED`) | Exactly one `Idempotency-Key` header; replay returns original `action_id`, `correlation_id`, and `Idempotent-Replay: true` |
| `GET /api/v1/actions/{action_id}` | Poll action status | Scoped strictly to owning agent (`404` cross-agent) |
| `POST /api/v1/actions/{action_id}/evaluate` | Run Safety -> Policy -> Risk pipeline | Idempotent replay on already-evaluated actions |
| `GET /api/v1/actions/{action_id}/evaluation` | Read persisted evaluation + latest `approval` summary | Used by SDK `get_approval()` while waiting |
| `POST /api/v1/actions/{action_id}/execute` | Execute `APPROVED` action (3-phase TX) | Replays existing `Execution` with `Idempotent-Replay: true` |
| `GET /api/v1/actions/{action_id}/execution` | Poll logical execution state | Never exposes internal `executions.idempotency_key` |
| `GET /api/v1/actions/{action_id}/execution/attempts` | List immutable attempt rows | Preserves `TIMEOUT` / `UNKNOWN` history |
| `GET /api/v1/executions/{execution_id}/diagnosis` | Read-only failure diagnosis | Agent-own OR reviewer (`DIAGNOSIS_READ`) |
| `POST /api/v1/executions/{execution_id}/recovery-decisions` | Evaluate & persist recovery decision | Never executes recovery itself |
| `GET /api/v1/executions/{execution_id}/recovery-decisions` | List sanitized recovery decisions | Agent-own OR reviewer (`RECOVERY_READ`) |

### 5.2 Reviewer & Operator Endpoints (Isolated Reviewer Auth + RBAC)

Supports `REVIEWER_AUTH_MODE`: `legacy_shared_key` (`X-Reviewer-Key` + `X-Reviewer-ID`), `hybrid`, or `oidc` (`Authorization: Bearer <JWT>` verified via RS256/ES256 JWKS + roles claim). Agent API keys are always rejected on reviewer-only mutation endpoints.

| Method & Path | Permission | Role in Demo |
| --- | --- | --- |
| `GET /api/v1/approvals/pending` | `APPROVAL_READ` | List pending refund approvals |
| `POST /api/v1/approvals/{approval_id}/approve` | `APPROVAL_DECIDE` | Approve pending refund |
| `POST /api/v1/approvals/{approval_id}/reject` | `APPROVAL_DECIDE` | Reject pending refund |
| `POST /api/v1/executions/{execution_id}/verify` | `EXECUTION_OPERATE` | Verify downstream Stripe refund state |
| `POST /api/v1/executions/{execution_id}/reconcile` | `EXECUTION_OPERATE` | Manual reconciliation (same service as worker) |
| `POST /api/v1/executions/sweep-stale` | `EXECUTION_OPERATE` | Mark stale `STARTED` attempts `UNKNOWN` |
| `POST /api/v1/recovery-decisions/{decision_id}/approve|deny|cancel|execute` | `RECOVERY_DECIDE` / `RECOVERY_EXECUTE` | Controlled recovery workflow |
| `GET /api/v1/dashboard/*` (12 read-only routes) | Reviewer / `AUDIT_READ` | Dashboard UI backing APIs |

---

## 6. Lifecycle State Machines

### 6.1 ActionRequest (`app/core/enums.py:ActionState`)

```text
RECEIVED -> AWAITING_APPROVAL -> APPROVED -> EXECUTING -> COMPLETED
         -> REJECTED (policy DENY or safety failure)
         -> APPROVED (policy ALLOW + eligible risk)
         -> ESCALATED (approval expired, verification discrepancy,
                       incomplete expected state, or reconciliation exhausted)
         -> FAILED (confirmed zero-side-effect failure only)
```

### 6.2 Approval (`ApprovalStatus`)

```text
PENDING -> APPROVED | REJECTED | EXPIRED | CANCELLED
```
- Partial unique index guarantees at most one `PENDING` approval per `action_id`.
- Financial actions (`payment.refund`) always require human approval (`Policy.REQUIRE_APPROVAL` and MVP recovery rule `FINANCIAL_ACTION_REQUIRES_APPROVAL`).

### 6.3 Execution (`ExecutionState`) & Verification (`verified_at`)

```text
EXECUTING -> SUCCEEDED (completed_at set, verified_at = NULL)
          -> FAILED    (confirmed zero side effect only)
          -> UNKNOWN   (TIMEOUT, connection drop, crash, 429, 5xx, malformed resp)
          -> ESCALATED (reconciliation unsupported or max attempts exceeded)

UNKNOWN -> RECONCILING -> SUCCEEDED (completed_at set, verified_at = NULL)
                       -> FAILED    (authoritative zero side effect)
                       -> UNKNOWN   (ABSENT or INDETERMINATE w/ backoff)
                       -> ESCALATED (max attempts reached)
```
- **Invariant:** Reconciliation (`SUCCEEDED`) sets `completed_at` and leaves `verified_at = NULL`. Only independent `OutcomeVerificationService.verify_execution()` sets `verified_at` upon validated `VerificationOutcome.VERIFIED`.
- **Invariant:** Historical `ExecutionAttempt` rows are immutable once finalized (`TIMEOUT` stays `TIMEOUT` even after reconciliation succeeds).

### 6.4 Failure & Recovery Lifecycle

- `ExecutionAttempt.status == TIMEOUT` hits `FailureClassifier` Rule 4 (`attempt_timeout`):
  - `category`: `NETWORK_TIMEOUT`
  - `severity`: `HIGH`
  - `certainty`: `POTENTIALLY_EXECUTED`
  - `may_have_executed`: `true`
- `select_proposed_recovery_action()` for `UNKNOWN` + `supports_outcome_lookup = True`:
  - Returns `RecoveryAction.RECONCILE` (never `RETRY` unless `execution.reconciliation_absent` AND both `supports_authoritative_absence` AND `supports_retry_after_absent` are `True` — which is `False` for Stripe).
- `ReconciliationService._finalize_linked_retry_decision_locked()` preserves canonical lock ordering (`ActionRequest -> Execution -> ExecutionAttempt -> RecoveryDecision`).

---

## 7. Database Records & Background Jobs Involved

All **12 existing PostgreSQL tables** (Alembic head `d7f2a9c4b1e8`) are reused unchanged:

| Table | Role in E2E Demo |
| --- | --- |
| `agents` | Demo LangGraph refund agent (`status=ACTIVE`, `environment=development`) |
| `agent_api_keys` | Peppered HMAC-SHA256 hashed key (`key_prefix` + `key_hash`) |
| `agent_permissions` | Explicit grant for `payment.refund` |
| `policies` | Active `payment.refund` policy returning `REQUIRE_APPROVAL` |
| `action_requests` | Caller submission, caller `idempotency_key`, frozen `policy_snapshot`, governance `status` |
| `risk_assessments` | Deterministic risk score & level (`payment.refund` financial risk) |
| `approvals` | Human review record (`PENDING` -> `APPROVED`), reviewer identity, timeout |
| `executions` | Single logical execution per `action_id`, internal `idempotency_key` (`ag_exec_...`), `external_reference`, `completed_at`, `verified_at` |
| `execution_attempts` | Immutable attempt history (`#1`: `SUCCEEDED` or `TIMEOUT`) |
| `recovery_decisions` | Persisted `RECONCILE` decision, immutable eligibility snapshot |
| `audit_events` | Append-only chronological trail + verification/reconciliation claim leases |
| `background_jobs` | Durable PostgreSQL job queue (`SKIP LOCKED`) |

Allowlisted background jobs (`BackgroundJobType`):
1. `STALE_EXECUTION_SCAN` — marks abandoned `STARTED` attempts `UNKNOWN`
2. `UNKNOWN_EXECUTION_RECONCILIATION` — dedup key `recon:{execution_id}`, invokes `ReconciliationService.reconcile_execution()`
3. `APPROVAL_EXPIRATION` — expires overdue `PENDING` approvals atomically
4. `WAIT_RECOVERY` — re-evaluates due `WAIT` decisions (never converts `WAIT` to `RETRY`)
5. `WORKER_MAINTENANCE` — reclaims expired job leases / dead-letters exhausted jobs

---

## 8. Deterministic Failure-Injection Strategy (Step 8C)

To keep the showcase 100% reproducible without requiring a Stripe account, API key, or live payment network:

1. Build a **test/demo-only deterministic local Stripe-compatible HTTP server** implementing:
   - `POST /v1/refunds` — validates `Idempotency-Key`, deduplicates repeated keys, creates refund record (`re_demo_...`), increments `side_effect_count`, supports scripted behaviors (`succeed`, `pending`, `hang_after_create`, `disconnect_after_create`, `error_400`, `error_500`).
   - `GET /v1/refunds/{refund_id}` — returns current refund object (`succeeded` / `pending` / `failed` / `404`), tracks lookup count.
   - Test/demo control endpoints (loopback-bound, disabled outside test/demo): `GET /_demo/state` (returns `side_effect_count`, refund IDs, request count), `POST /_demo/mode`, `POST /_demo/reset`.
2. Configure `AgentGuard` using the **existing** `StripeRefundTestAdapter`:
   - `STRIPE_REFUND_ADAPTER_ENABLED=true`
   - `STRIPE_TEST_API_KEY=sk_test_<synthetic-non-secret-demo-token>` (validated test-mode prefix)
   - `STRIPE_API_BASE_URL=http://127.0.0.1:<local_port>` (permitted in `development`/`test` by `Settings.validate_stripe_test_settings`)
   - `EXECUTION_ISOLATION_ENABLED=true`
   - `EXECUTION_TIMEOUT_SECONDS` (or `EXECUTION_ADAPTER_TIMEOUT_OVERRIDES={"stripe-refund-test": 1.5}` for fast deterministic timeout showcase)
3. **Never** connect to live Stripe (`sk_live_` / `rk_live_` remain hard-blocked by `Settings` and `StripeRefundTestAdapter`).
4. **Never** modify `StripeRefundTestAdapter.capabilities` flags for demo convenience.
5. **Reconcile/verify optional manual Test Mode:** Document how a developer with a real Stripe Test Mode key can swap `STRIPE_API_BASE_URL` back to `https://api.stripe.com` manually.

---

## 9. Dashboard Visibility Plan (Step 8D)

Existing pages reused with minimal targeted enhancements:

| Page | Existing Coverage | Step 8D Enhancement |
| --- | --- | --- |
| `Overview` | KPI cards + distribution charts (`UNKNOWN` separate from `FAILED`) | Verify `UNKNOWN` and pending recovery KPI clarity |
| `Agents` / `Actions` / `Approvals` | Sanitized paginated tables & detail drawers | Preserve read-only boundaries and RBAC |
| `Executions` | Filtered list with status/verification badges | Visually distinguish `UNKNOWN`, `TIMEOUT`, `FAILED`, `SUCCEEDED`, `VERIFIED`, `DISCREPANCY`, `INDETERMINATE` |
| `ExecutionDetails` | Summary, diagnosis, attempts table, recovery list, recent execution audit refs | Add **unified chronological lifecycle timeline** (merge `getActionDetail` + `getExecutionDetail` audit refs sorted `ASC`, deduplicated by `id`) + clear status semantics legend (`UNKNOWN` is never displayed as `FAILED`) |
| `Recovery` | Filterable decision table + detail drawer | Update stale `"Step 6D"` text to current read-only description; verify diagnosis certainty + `RECONCILE` visibility |
| `AuditLogs` | Sanitized append-only audit log explorer | Preserve redaction and `AUDIT_READ` RBAC |

---

## 10. Security Boundaries

- **External agent isolation:** `examples/langgraph_refund_agent/` receives only `AGENTGUARD_BASE_URL` and `AGENTGUARD_API_KEY`. It never imports `stripe`, never holds `STRIPE_TEST_API_KEY`, and cannot invoke any local refund callable.
- **Subprocess isolation:** `SubprocessExecutionRunner` uses a minimal env allowlist (`BASE_ENV_ALLOWLIST`), explicit denylist (`FORBIDDEN_ENV_VARS`), pinned `PYTHONPATH`, bounded stdout/stderr pipes, and injects `STRIPE_TEST_*` **only** into `stripe-refund-test` workers.
- **Idempotency separation:** Caller's `Idempotency-Key` belongs to `action_requests`. AgentGuard generates a separate internal `executions.idempotency_key` (`ag_exec_...`) passed to Stripe — never exposed in API responses, logs, audit events, or dashboard DTOs.
- **Frontend safety:** Zero credentials persisted to `localStorage` or `sessionStorage`; existing `redactSensitiveText` preserved; no fake mutation buttons added to read-only dashboard views.
- **No secret leakage:** `.env` is never read, printed, or modified; synthetic demo Stripe key uses `sk_test_` dummy pattern (constructed safely if needed so GitHub secret scanning is never triggered).
- **No auth/policy bypass:** Demo requires real `Agent` Bearer auth, real `Policy` evaluation, real `RiskAssessment`, and real reviewer approval.

---

## 11. Reproducible Demo Setup (Windows PowerShell — Summary)

Exact step-by-step commands, expected output, troubleshooting, and cleanup will live in `docs/week8-end-to-end-demo-guide.md` (Step 8E). At a high level:

1. Start PostgreSQL 16 and Redis 7 via `docker compose up -d`.
2. Run migrations: `uv run alembic upgrade head` (expects `d7f2a9c4b1e8`).
3. Start the deterministic local Stripe-compatible test provider on `127.0.0.1:<port>`.
4. Start FastAPI (`uv run uvicorn app.main:app`) with `STRIPE_REFUND_ADAPTER_ENABLED=true` and `STRIPE_API_BASE_URL` pointing at the local test provider.
5. Start the durable worker (`uv run python -m app.workers.main`) with matching settings.
6. Provision a demo agent (`uv run python -m app.cli create-agent --name demo-refund-agent --environment development`) and seed its `payment.refund` permission + `REQUIRE_APPROVAL` policy.
7. Run `examples/langgraph_refund_agent/` for Scenario A, Scenario B1, and Scenario B2.
8. Approve pending actions via the reviewer API, observe worker reconciliation, and inspect the complete lifecycle in the React dashboard (`npm run dev` in `frontend/`).

---

## 12. Planned Files & Tests for Steps 8B–8E

| Step | Planned Files | Planned Tests |
| --- | --- | --- |
| **8B** *(done)* | `examples/langgraph_refund_agent/` (`__init__.py`, `agent.py`, `config.py`, `refund_tool.py`, `README.md`) | `tests/unit/test_langgraph_refund_agent.py` (10 passed), `tests/integration/test_langgraph_refund_agent_integration.py` (3 passed live PG16) |
| **8C** *(done)* | `app/modules/execution/router.py`, `app/modules/recovery/router.py`, `examples/local_stripe_provider/` (`__init__.py`, `server.py`) | `tests/unit/test_adapter_registry_consistency.py` (3 passed), `tests/integration/test_week8_e2e_stripe_scenarios.py` (6 passed — A/B1/B2 × 2 live PG16) |
| **8D** *(done)* | `frontend/src/utils/timeline.ts`, `frontend/src/components/common/LifecycleTimeline.tsx`, `ExecutionDetails.tsx`, `StatusBadge.tsx`, `Executions.tsx`, `Actions.tsx`, `AuditLogs.tsx`, `Recovery.tsx`, `Overview.tsx`, `utils/redact.ts` | `frontend/src/test/lifecycle.test.tsx` (8 passed; 23/23 total Vitest, typecheck, lint, build green) |
| **8E** *(done)* | `docs/week8-end-to-end-demo-guide.md`, `docs/week8-end-to-end-demo-architecture.md`, `README.md` | Full backend regression (`577 passed, 1 skipped` live PG16), frontend (`23/23` Vitest, typecheck, lint, build), Ruff clean, PR #1 merged (`f12d11b`) |
