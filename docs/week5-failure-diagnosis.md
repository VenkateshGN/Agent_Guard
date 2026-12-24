# AgentGuard — Week 5 Step 5C: Failure Diagnosis Engine

> Documents the **implemented** Week 5 Step 5C Failure Diagnosis Engine. Recovery policy evaluation, `RecoveryDecision` creation/approval, and automatic retries are **not** implemented in Step 5C.

## 1. Purpose

The Failure Diagnosis Engine answers five deterministic, read-only questions from persisted AgentGuard records (`ActionRequest`, `Execution`, `ExecutionAttempt`, and `AuditEvent`):

1. What happened during the execution attempt?
2. What is the most likely failure category?
3. Did the operation definitely fail with zero side effects, possibly execute, or execute with an inconsistent result?
4. How strong is the available evidence?
5. Which sanitized evidence references support the diagnosis?

It never authorizes retries, never modifies database state, never emits audit events, and uses no LLM.

---

## 2. Failure Taxonomy

Closed `StrEnum` definitions live in [`app/modules/diagnosis/schemas.py`](../app/modules/diagnosis/schemas.py):

- **`FailureCategory`:** `AUTHENTICATION_FAILURE`, `AUTHORIZATION_FAILURE`, `VALIDATION_FAILURE`, `RATE_LIMITED`, `PROVIDER_UNAVAILABLE`, `NETWORK_TIMEOUT`, `CONNECTION_FAILURE`, `BUSINESS_REJECTION`, `VERIFICATION_DISCREPANCY`, `UNKNOWN_FAILURE`.
- **`FailureSeverity`:** `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- **`FailureCertainty`:** `CONFIRMED_NO_SIDE_EFFECT`, `POTENTIALLY_EXECUTED`, `CONFIRMED_EXECUTED_INCONSISTENT`, `INSUFFICIENT_EVIDENCE`.

---

## 3. Classification Table

| Scenario | Attempt Status | Execution Status | Structured `error_type` / Evidence | Category | Severity | Certainty | `may_have_executed` |
|---|---|---|---|---|---|---|---|
| Discrepancy after `SUCCEEDED` | `SUCCEEDED` | `SUCCEEDED` | `execution.verification_discrepancy` | `VERIFICATION_DISCREPANCY` | `CRITICAL` | `CONFIRMED_EXECUTED_INCONSISTENT` | `true` |
| Discrepancy with non-`SUCCEEDED` | any | non-`SUCCEEDED` | `execution.verification_discrepancy` | `VERIFICATION_DISCREPANCY` | `CRITICAL` | `INSUFFICIENT_EVIDENCE` | `true` |
| Pre-execution auth rejection | `FAILED` | `FAILED` | `AUTHENTICATION_ERROR` / `AUTH_FAILURE` / `INVALID_CREDENTIALS` | `AUTHENTICATION_FAILURE` | `HIGH` | `CONFIRMED_NO_SIDE_EFFECT` | `false` |
| Pre-execution authz rejection | `FAILED` | `FAILED` | `AUTHORIZATION_ERROR` / `PERMISSION_DENIED` / `FORBIDDEN` | `AUTHORIZATION_FAILURE` | `HIGH` | `CONFIRMED_NO_SIDE_EFFECT` | `false` |
| Pre-execution validation error | `FAILED` | `FAILED` | `VALIDATION_ERROR` / `INVALID_REQUEST` / `SCHEMA_VALIDATION_FAILED` | `VALIDATION_FAILURE` | `LOW` | `CONFIRMED_NO_SIDE_EFFECT` | `false` |
| Rate limited before execution | `FAILED` | `FAILED` | `RATE_LIMITED` / `RATE_LIMIT_EXCEEDED` / `TOO_MANY_REQUESTS` | `RATE_LIMITED` | `LOW` | `CONFIRMED_NO_SIDE_EFFECT` | `false` |
| Confirmed pre-exec unavailable | `FAILED` | `FAILED` | `SERVICE_UNAVAILABLE_PRE_EXECUTION` / `PROVIDER_UNAVAILABLE_PRE_EXECUTION` / `MAINTENANCE_MODE` | `PROVIDER_UNAVAILABLE` | `MEDIUM` | `CONFIRMED_NO_SIDE_EFFECT` | `false` |
| Definitive business rejection | `FAILED` | `FAILED` | `BUSINESS_REJECTION` / `INSUFFICIENT_FUNDS` / `ALREADY_REFUNDED` / `ORDER_CLOSED` / `POLICY_REJECTED` / `INVALID_STATE` | `BUSINESS_REJECTION` | `MEDIUM` | `CONFIRMED_NO_SIDE_EFFECT` | `false` |
| Ambiguous HTTP 5xx | `FAILED` / `UNKNOWN` | any | `HTTP_500` / `HTTP_502` / `HTTP_503` / `SERVICE_UNAVAILABLE` / `http_status` 500–599 | `PROVIDER_UNAVAILABLE` | `HIGH` | `POTENTIALLY_EXECUTED` | `true` |
| Timeout on refund/action | `TIMEOUT` | `UNKNOWN` | `TimeoutError` / `NETWORK_TIMEOUT` / etc. | `NETWORK_TIMEOUT` | `HIGH` | `POTENTIALLY_EXECUTED` | `true` |
| Timeout later reconciled `FAILED` | `TIMEOUT` | `FAILED` | `execution.reconciled_failed` | `NETWORK_TIMEOUT` | `MEDIUM` | `INSUFFICIENT_EVIDENCE` | `true` |
| Timeout later reconciled `SUCCEEDED` | `TIMEOUT` | `SUCCEEDED` | `execution.reconciled_succeeded` (no discrepancy) | `NETWORK_TIMEOUT` | `LOW` | `INSUFFICIENT_EVIDENCE` | `true` |
| Connection drop after dispatch | `UNKNOWN` / `FAILED` | `UNKNOWN` / `FAILED` | `ConnectionResetError` / `CONNECTION_FAILURE` / etc. | `CONNECTION_FAILURE` | `HIGH` | `POTENTIALLY_EXECUTED` | `true` |
| Stale `STARTED` attempt | `STARTED` | `EXECUTING` | elapsed >= stale window | `NETWORK_TIMEOUT` | `HIGH` | `POTENTIALLY_EXECUTED` | `true` |
| Malformed result / unexpected exception | `UNKNOWN` | `UNKNOWN` | `MalformedAdapterResult` / exception class | `UNKNOWN_FAILURE` | `HIGH` | `POTENTIALLY_EXECUTED` | `true` |
| Missing/unknown `error_type` | `FAILED` | `FAILED` | `None` or unrecognized token | `UNKNOWN_FAILURE` | `MEDIUM` | `INSUFFICIENT_EVIDENCE` | `true` |
| Missing attempts | none | any | no `execution_attempts` rows | `UNKNOWN_FAILURE` | `HIGH` / `MEDIUM` | `INSUFFICIENT_EVIDENCE` | varies |
| Contradictory evidence | `FAILED` | `FAILED` | success audit, ext ref, prior unresolved attempt, `verified_at`, etc. | allowlisted or `UNKNOWN_FAILURE` | `HIGH` | `INSUFFICIENT_EVIDENCE` | `true` |

---

## 4. Confirmed Zero-Side-Effect Safeguards

`FailureCertainty.CONFIRMED_NO_SIDE_EFFECT` is returned from **exactly one** branch in [`classifier.py`](../app/modules/diagnosis/classifier.py), requiring all five invariants simultaneously:

1. Latest finalized `ExecutionAttempt.status == FAILED`.
2. Represents the Week 4 `AdapterOutcome.FAILED` contract (definitive pre-side-effect failure).
3. `Execution.status == FAILED`.
4. Exact, case-sensitive match of `latest_attempt.error_type` against `CONFIRMED_NO_SIDE_EFFECT_ERROR_TYPES`.
5. No contradictory evidence: no `verified_at`, no verification discrepancy, no `execution.succeeded` / `execution.reconciled_succeeded` event, no external reference on execution or any attempt, no ambiguous/contradictory reconciliation event, no HTTP 5xx status metadata, no `COMPLETED`/`EXECUTING` action status, and no prior `SUCCEEDED`, unresolved ambiguous attempt, or prior ambiguous error token.

---

## 5. Evidence Collection & Sanitization

`FailureEvidenceCollector` ([`evidence.py`](../app/modules/diagnosis/evidence.py)) is read-only and allowlist-based:

- **Collected:** execution/action/attempt statuses, attempt number, timestamps, allowlisted `error_type` token (`^[A-Za-z][A-Za-z0-9_]{0,63}$`), sanitized `external_reference`, `http_status` (100–599), `adapter` name, stale-`STARTED` status, prior attempt summaries, relevant `execution.*` audit event types, and validated verification discrepancy `{field_name, reason_code}` pairs.
- **Never collected or exposed:** `executions.idempotency_key`, `action_requests.idempotency_key`, `requested_payload`, `context`, `policy_snapshot`, `error_message` (completely ignored), `claim_token`, `safe_summary`, credentials, headers, or arbitrary metadata.
- No substring or prefix matching is performed on provider error messages.

---

## 6. Read-Only API Contract

`GET /api/v1/executions/{execution_id}/diagnosis`

- **Agent Bearer auth:** strictly scoped to the agent's own executions (`404 EXECUTION_NOT_FOUND` on cross-agent or missing). Note: standard Agent Bearer authentication updates `agent_api_keys.last_used_at`; diagnosis itself never writes to `action_requests`, `executions`, `execution_attempts`, `recovery_decisions`, or `audit_events`.
- **Reviewer auth (`X-Reviewer-Key` + `X-Reviewer-ID`):** follows existing isolated reviewer auth (`503 REVIEWER_AUTH_NOT_CONFIGURED` if unconfigured, `401` on invalid credentials, `422` on missing/invalid `X-Reviewer-ID`).
- **Ambiguous dual auth:** sending both `Authorization` and reviewer headers returns `401 AMBIGUOUS_AUTH_HEADERS`.
- **Unauthenticated:** returns `401 AUTHENTICATION_REQUIRED`.
- **Response (`DiagnosisResult`):** `execution_id`, `action_id`, `category`, `severity`, `certainty`, `summary`, `evidence[]`, `may_have_executed`, `latest_attempt_number`, `diagnosed_at`.

---

## 7. Known Limitations

- Diagnosis depends on adapters emitting exact allowlisted `error_type` tokens for pre-side-effect failures; non-allowlisted tokens intentionally fail closed to `INSUFFICIENT_EVIDENCE`.
- No recovery recommendation, retry authorization, `RecoveryDecision` persistence, or automated recovery execution is performed in Step 5C (deferred to Step 5D+).
- Shared-key reviewer authentication remains an MVP boundary (documented in Week 3).
