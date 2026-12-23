# AgentGuard — Week 3 Architecture: Safety, Policy, Risk, Evaluation & Human Approval

> Covers the **implemented and verified** Week 3 scope (Steps 3A–3F). Execution Control, Outcome Verification, Failure Diagnosis, Recovery, Python SDK, and the React dashboard are **future roadmap items** and are not implemented here.

---

## 1. Module Responsibilities

Week 3 adds five cohesive, modular-monolith modules under `app/modules/` (alongside the pre-existing Week 2 `gateway/` and `audit/` modules, for seven total module directories):

| Module | Path | Responsibility | Purity / Side Effects |
|---|---|---|---|
| **Action Safety Engine** | `app/modules/safety/` | Universal structural validation, token-normalized secret/credential detection, and `ActionTypeSpec` registry validation (`payment.refund`, `payment.payout`, `inventory.read`). | Pure, deterministic, no DB/IO. |
| **Policy Evaluation Engine** | `app/modules/policy/` | Strict `PolicyRulesSchema` validation (Pydantic v2), SHA-256 rule hashing, action/condition matching, deny-overrides conflict resolution, and deterministic snapshot generation. | Pure evaluator + read-only `PolicyRepository`. |
| **Risk Assessment Engine** | `app/modules/risk/` | Six-factor deterministic 0–100 risk scorer using validated `Settings` thresholds, weights, and `USD` financial bands. | Pure, deterministic, no DB/IO. |
| **Evaluation Orchestrator** | `app/modules/evaluation/` | Coordinates `Safety -> Policy -> Risk -> Atomic Persistence` with `SELECT ... FOR UPDATE`, idempotent replay, and agent-scoped endpoints. | Owns DB transactions; flush-only repository. |
| **Human Approval Manager** | `app/modules/approvals/` | Isolated reviewer authentication, pending approval queue, atomic approve/reject decisions, opportunistic expiry, and explicit batch expiry sweep. | Owns DB transactions; flush-only repository. |

All persistence reuses the existing Week 1 SQLAlchemy 2.0 ORM models (`alembic` head `ff0546ee56fe`, zero new migrations) and the append-only `AuditRepository`.

---

## 2. Action Evaluation Lifecycle

```text
RECEIVED
  │
  ├─► 1. Action Safety Engine fails
  │      └─► REJECTED + AuditEvent("action.safety_rejected")
  │          (No Policy call, no RiskAssessment, no Approval)
  │
  ├─► 2. Policy Evaluation returns DENY (explicit, default-deny, or invalid relevant policy)
  │      └─► REJECTED + policy_snapshot + AuditEvent("action.policy_denied")
  │          (No RiskAssessment, no Approval; risk never overrides DENY)
  │
  ├─► 3. Risk Assessment score >= critical_threshold (default 80)
  │      └─► ESCALATED + policy_snapshot + RiskAssessment + AuditEvent("action.escalated")
  │          (No Approval)
  │
  ├─► 4. Policy REQUIRE_APPROVAL OR score > effective_max_risk_score_for_auto_approve
  │      └─► AWAITING_APPROVAL + policy_snapshot + RiskAssessment + Approval(PENDING)
  │          + AuditEvent("approval.requested")
  │
  └─► 5. Otherwise
         └─► APPROVED + policy_snapshot + RiskAssessment + AuditEvent("action.approved")
```

- A transient `VALIDATING` state is **never** committed separately; each evaluation commits atomically once and records `"intermediate_state": "VALIDATING"` in `AuditEvent.event_data`.
- Re-evaluating an action whose status is no longer `RECEIVED` returns the persisted summary with `idempotent_replay: true` and HTTP header `Idempotent-Replay: true` without creating duplicate records or audit events.
- Week 3 **never** creates `Execution` or `ExecutionAttempt` records and makes no external network or business-system calls.

---

## 3. Safety & Policy Evaluation

### Action Safety Engine (`app/modules/safety/`)
- Validates payload structure, finite numeric values (rejecting `NaN`, `Infinity`, booleans as numbers), control characters, target string validity, and context sanity.
- Amount sign rules live strictly in `ActionTypeSpec` (e.g., `payment.refund` and `payment.payout`), not universally across unrelated or unknown action types.
- Detects sensitive field names via token normalization (underscores, hyphens, dots, camelCase) and high-confidence credential patterns without ever exposing matched secret values in findings, logs, or audit events.

### Policy Evaluation Engine (`app/modules/policy/`)
- Loads active policies assigned to the authenticated agent via `PolicyRepository.list_active_policies_for_agent()` (single read-only JOIN).
- **Fail-closed default-deny:** zero matching `ALLOW` policies → `DENY` (`NO_MATCHING_ALLOW_POLICY`); malformed rules on any relevant policy → `DENY` (`INVALID_RELEVANT_POLICY`).
- **Effect precedence:** `DENY > REQUIRE_APPROVAL > ALLOW` (tie-breaking: `priority ASC`, `version DESC`, `policy_id ASC`).
- **Risk cap:** uses the strictest (`min`) `max_risk_score_for_auto_approve` across matching `ALLOW`/`REQUIRE_APPROVAL` policies, defaulting to `Settings.default_max_auto_approve_risk` (`risk_high_threshold - 1`, default `49`).
- **Approval timeout & reason pairing:** uses the minimum `approval_timeout_minutes` across matching `REQUIRE_APPROVAL` policies (tie-broken deterministically) and pairs `approval_reason` from that exact same policy while keeping `winning_policy_id` / `winning_policy_version` on the overall winning policy.
- Persists a deterministic JSONB snapshot on `action_requests.policy_snapshot` containing `rules_sha256`, decision provenance, effective risk cap, and timeout provenance.

---

## 4. Risk Scoring Methodology & Default Thresholds

Configured in `app/core/config.py` and consumed through `RiskScoringConfig.from_settings(settings)`:

| Factor | Default Weight |
|---|---|
| Action sensitivity | `25` |
| Financial impact (`USD` base currency; no external FX conversion) | `30` |
| Reversibility | `15` |
| Target criticality | `10` |
| Permission & policy posture | `10` |
| Context completeness | `10` |
| **Total** | **`100`** |

- **Default level thresholds:** `LOW` (`0–24`), `MEDIUM` (`25–49`), `HIGH` (`50–79`), `CRITICAL` (`80–100`).
- **Default auto-approval ceiling:** `risk_high_threshold - 1` = `49`.
- **Default `USD` financial bands:** `low_max=100`, `medium_max=500`, `high_max=2500`.
- `EvaluationService` forwards optional `sensitivity` from the winning policy's validated `PolicyRulesSchema` into `assess_risk()`.

---

## 5. Approval Lifecycle & Reviewer Authentication

### Isolated Reviewer Authentication (`app/modules/approvals/dependencies.py`)
- Separate from Agent Bearer API-key authentication (`Authorization: Bearer ...` is ignored/rejected with `401` on all approval endpoints).
- Optional setting: `REVIEWER_API_KEY` (`SecretStr | None = None`; validated non-blank and `>= 32` chars when set). Startup succeeds when unset; calling any approval endpoint when unset fails closed with `503 REVIEWER_AUTH_NOT_CONFIGURED`.
- Headers required on every approval endpoint:
  - `X-Reviewer-Key`: single header (`<= 512` chars, no whitespace/control chars), compared against `REVIEWER_API_KEY` via SHA-256 digests + `hmac.compare_digest()`.
  - `X-Reviewer-ID`: single header (`^[a-zA-Z0-9][a-zA-Z0-9._@:-]{1,119}$`, 2–120 chars, no whitespace/control chars).
- Request-body identity injection (`approver_id`, `reviewer_id`) is rejected via Pydantic `extra="forbid"` (`422`).
- Credentials and malformed reviewer IDs are never logged or echoed in error responses.

### Approval State Transitions

| Current Approval | Current Action | Operation | Result Approval | Result Action | Audit Event | HTTP |
|---|---|---|---|---|---|---|
| `PENDING` (active) | `AWAITING_APPROVAL` | Approve | `APPROVED` | `APPROVED` | `approval.approved` | `200` |
| `PENDING` (active) | `AWAITING_APPROVAL` | Reject | `REJECTED` | `REJECTED` | `approval.rejected` | `200` |
| `PENDING` (`expires_at <= now`) | `AWAITING_APPROVAL` | Approve / Reject | `EXPIRED` *(committed)* | `ESCALATED` *(committed)* | `approval.expired` | `409` (`APPROVAL_EXPIRED`) |
| `PENDING` (`expires_at <= now`) | `AWAITING_APPROVAL` | Expire sweep | `EXPIRED` | `ESCALATED` | `approval.expired` | `200` |
| `APPROVED` / `REJECTED` / `CANCELLED` | any | Approve / Reject | Unchanged | Unchanged | None | `409` (`APPROVAL_ALREADY_DECIDED`) |
| `EXPIRED` | any | Approve / Reject | Unchanged | Unchanged | None | `409` (`APPROVAL_EXPIRED`) |
| `PENDING` | `!= AWAITING_APPROVAL` | Approve / Reject | Unchanged | Unchanged | None | `409` (`APPROVAL_ACTION_STATE_CONFLICT`) |

- Rejecting stores the rejection reason in `approvals.reason` (no migration) and preserves both `previous_request_reason` and `rejection_reason` in `approval.rejected.event_data`.
- `GET /api/v1/approvals/pending` is strictly read-only, filters out expired rows, joins the latest `RiskAssessment` via `DISTINCT ON (action_id)`, orders by `expires_at ASC NULLS LAST, created_at ASC, id ASC`, and omits `requested_payload`, `context`, `policy_snapshot`, `rules`, `factors`, and credentials.

---

## 6. REST API Endpoints (Week 3)

### Evaluation Endpoints (Agent Bearer Auth, strictly `agent_id`-scoped)
| Method & Path | Purpose |
|---|---|
| `POST /api/v1/actions/{action_id}/evaluate` | Evaluate a `RECEIVED` action or replay persisted result (`Idempotent-Replay: true`). Sets `X-Correlation-ID` to the action's correlation ID. |
| `GET /api/v1/actions/{action_id}/evaluation` | Return safe persisted evaluation summary (`404` for cross-agent access). |
| `GET /api/v1/actions/{action_id}/risk-assessments` | List historical `RiskAssessment` records for an owning agent's action (newest first). |

### Approval Endpoints (Reviewer Auth: `X-Reviewer-Key` + `X-Reviewer-ID`)
| Method & Path | Purpose |
|---|---|
| `GET /api/v1/approvals/pending` | Paginated (`limit` 1–100, `offset >= 0`) read-only list of non-expired `PENDING` approvals. |
| `POST /api/v1/approvals/{approval_id}/approve` | Approve a pending approval (optional `comment`, max 1000 chars). |
| `POST /api/v1/approvals/{approval_id}/reject` | Reject a pending approval (required `reason`, 3–1000 chars, stripped, no control chars). |
| `POST /api/v1/approvals/expire` | Explicit bounded batch expiry sweep (`limit` 1–500); independent per-item commits. |

On approval endpoints, the HTTP response header `X-Correlation-ID` strictly reflects the **current request correlation ID**, while the decision JSON body's `correlation_id` and audit events preserve the **original `ActionRequest` correlation ID**.

---

## 7. Audit Events

Written exclusively through the append-only `AuditRepository` (no update/delete):

| Event Type | `actor_type` | `actor_id` |
|---|---|---|
| `action.safety_rejected` | `SYSTEM` | `"evaluation-orchestrator"` |
| `action.policy_denied` | `POLICY_ENGINE` | `"policy-engine"` |
| `action.approved` | `POLICY_ENGINE` | `"evaluation-orchestrator"` |
| `action.escalated` | `SYSTEM` | `"evaluation-orchestrator"` |
| `approval.requested` | `SYSTEM` | `"evaluation-orchestrator"` |
| `approval.approved` | `HUMAN` | Authenticated `reviewer_id` |
| `approval.rejected` | `HUMAN` | Authenticated `reviewer_id` |
| `approval.expired` | `SYSTEM` | `"approval-manager"` |

---

## 8. Transaction & Concurrency Guarantees

- **Canonical lock order:** `ActionRequest` (`FOR UPDATE`) → `Approval` (`FOR UPDATE`) across both Evaluation and Approval modules, eliminating lock-order inversion deadlocks.
- **Flush-only repositories:** All repositories call `session.flush()` only; services own `commit()` / `rollback()`.
- **Opportunistic expiry:** On overdue `PENDING` approval decision attempts, `EXPIRED` + `ESCALATED` + `approval.expired` are **committed before** raising `409 APPROVAL_EXPIRED`.
- **Batch expiry sweeps:** Order candidates by `action_id ASC, approval_id ASC` and commit each item in its own transaction so a race/failure on one row never rolls back earlier expirations.
- **Atomic rollback:** Audit-append or commit failures roll back all state changes atomically.
- **Idempotency defense-in-depth:** `uq_approvals_one_pending_per_action` partial unique index prevents duplicate `PENDING` approvals; `EvaluationService` handles concurrent races via `FOR UPDATE` + conflict replay.

---

## 9. Verification Summary (Live PostgreSQL 16)

Verified in Step 3F-4 against Docker Compose `postgres:16-alpine` (`localhost:5433`) and `redis:7-alpine` (`localhost:6379`) at Alembic head `ff0546ee56fe`:

- `uv run pytest tests/security/test_approval_security.py -q` → `7 passed`
- `uv run pytest -m integration -q` → `38 passed` (including live PostgreSQL concurrency Races A, B, C, `DISTINCT ON` latest-risk listing, opportunistic/batch expiry, rollback atomicity, and `COUNT(*) == 0` in `executions` and `execution_attempts`)
- `uv run pytest -q` → **`320 passed, 1 warning`** (pre-existing `StarletteDeprecationWarning`)
- `uv run ruff check .` → `All checks passed!`
- `uv run ruff format --check .` → `91 files already formatted`
- Post-test database row counts: `0` rows across all 11 tables.

---

## 10. Known MVP Limitations & Future Work

- **Shared reviewer key:** `REVIEWER_API_KEY` + caller-asserted `X-Reviewer-ID` is an MVP control, not cryptographic individual identity verification or RBAC. Production deployments should migrate to OIDC/JWT with individual identities and role claims.
- **`approvals.reason` reuse:** Without a schema migration, rejection reasons overwrite `approvals.reason` while preserving `previous_request_reason` in `approval.rejected.event_data`. A future migration may add a dedicated `decision_reason` column.
- **Batch expiry fault isolation:** Verified via unit tests; not duplicated as a live fault-injection integration test.
- **FastAPI validation order:** On malformed path UUIDs or extra body fields, FastAPI may return `422` before evaluating `get_authenticated_reviewer` (standard FastAPI behavior).
- **Sensitivity extraction:** `EvaluationService` extracts optional `sensitivity` from the winning policy's validated `PolicyRulesSchema` so approved Step 3C files remained untouched.
- **Future roadmap (not yet implemented):** Execution Controller, Outcome Verification, Failure Diagnosis, Intelligent Recovery, Python SDK, LangGraph/n8n integrations, background scheduler, and React + TypeScript dashboard.
