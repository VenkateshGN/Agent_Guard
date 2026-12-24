# Week 6 — Step 6C: Dashboard Backend APIs & Administrative Observability

This document describes the read-only administrative observability APIs introduced under `/api/v1/dashboard`. These endpoints supply the upcoming React + TypeScript dashboard without duplicating safety, policy, risk, execution, diagnosis, or recovery logic.

## 1. Architecture

Module location: `app/modules/dashboard/`

| File | Responsibility |
| --- | --- |
| `dependencies.py` | Reviewer-only authentication alias (`require_dashboard_reviewer = get_authenticated_reviewer`). |
| `filters.py` | Pagination bounds, UTC date-range validation, LIKE wildcard escaping, external-reference validation, and strict audit `event_data` allowlist projection. |
| `schemas.py` | Strict allowlisted Pydantic v2 response DTOs and `PaginatedResponse[T]`. |
| `repository.py` | Strictly read-only SQLAlchemy 2.0 queries with SQL `COUNT`/`CASE` aggregations, JOINs, grouped subqueries, and deterministic ordering. |
| `service.py` | Read-only orchestration reusing `FailureDiagnosisService.diagnose_for_reviewer()` and `parse_iso_utc()`. |
| `router.py` | 12 synchronous `def` FastAPI `GET` endpoints under `/api/v1/dashboard`. |

No database migrations are required; all endpoints query the existing Alembic head `c4d9e8f1a2b3` tables directly.

## 2. Authentication & Authorization

- Every `/api/v1/dashboard/*` endpoint requires **isolated reviewer authentication**:
  - `X-Reviewer-Key`: matched in constant time (`hmac.compare_digest` over SHA-256 digests) against `REVIEWER_API_KEY`.
  - `X-Reviewer-ID`: validated non-blank reviewer identifier matching `^[a-zA-Z0-9][a-zA-Z0-9._@:-]{1,119}$`.
- Agent `Authorization: Bearer ...` credentials are **never accepted** (`401 INVALID_REVIEWER_CREDENTIALS`).
- Missing, duplicate, malformed, or invalid `X-Reviewer-Key` returns `401 INVALID_REVIEWER_CREDENTIALS`.
- When `REVIEWER_API_KEY` is unconfigured, requests fail closed with `503 REVIEWER_AUTH_NOT_CONFIGURED`.
- **Known MVP limitation:** shared-key authentication with caller-asserted `X-Reviewer-ID` is not production-grade individual identity verification. Production deployments should migrate to OIDC/JWT + RBAC.

## 3. Endpoint Catalogue

All endpoints are HTTP `GET`, synchronous, and strictly read-only (zero database writes, zero audit events emitted on reads).

| Method & Path | Purpose | Query Parameters |
| --- | --- | --- |
| `GET /api/v1/dashboard/overview` | Aggregate operational counts from PostgreSQL | — |
| `GET /api/v1/dashboard/agents` | Paginated registered agents | `limit`, `offset`, `search`, `status`, `environment` |
| `GET /api/v1/dashboard/agents/{agent_id}` | Agent detail + per-agent aggregate statistics | — |
| `GET /api/v1/dashboard/actions` | Paginated submitted actions with `agent_name` | `limit`, `offset`, `agent_id`, `action_type`, `status`, `correlation_id`, `created_from`, `created_to` |
| `GET /api/v1/dashboard/actions/{action_id}` | Action detail + policy summary, risk, approval, execution summary, recent audit refs | — |
| `GET /api/v1/dashboard/approvals` | Paginated human approval records | `limit`, `offset`, `status`, `action_id`, `created_from`, `created_to` |
| `GET /api/v1/dashboard/executions` | Paginated logical executions with `attempt_count` | `limit`, `offset`, `status`, `agent_id`, `action_id`, `created_from`, `created_to` |
| `GET /api/v1/dashboard/executions/{execution_id}` | Execution detail + verification status, attempts, diagnosis, recovery decisions, audit refs | — |
| `GET /api/v1/dashboard/executions/{execution_id}/diagnosis` | Reviewer-scoped deterministic failure diagnosis with `suggested_next_step` | — |
| `GET /api/v1/dashboard/recovery-decisions` | Paginated recovery decisions | `limit`, `offset`, `recovery_action`, `status`, `execution_id`, `created_from`, `created_to` |
| `GET /api/v1/dashboard/recovery-decisions/{decision_id}` | Recovery decision detail + allowlisted snapshot summary | — |
| `GET /api/v1/dashboard/audit-events` | Paginated append-only audit events with sanitized `event_data` | `limit`, `offset`, `event_type`, `actor_type`, `action_id`, `execution_id`, `created_from`, `created_to` |

## 4. Pagination, Ordering & Filtering

List endpoints return:

```json
{
  "items": [],
  "total": 0,
  "limit": 20,
  "offset": 0
}
```

- `limit`: default `20`, minimum `1`, maximum `100` (`422` otherwise).
- `offset`: default `0`, minimum `0` (`422` otherwise).
- Ordering: `created_at DESC, id DESC` (execution attempts inside execution detail are ordered `attempt_number ASC, id ASC`).
- `search` and `correlation_id`: trimmed, bounded to `128` characters, and LIKE-wildcard escaped (`\`, `%`, `_`).
- `created_from` / `created_to`: normalized to UTC (naive timestamps treated as UTC). Inverted ranges (`created_from > created_to`) return `422 INVALID_DATE_RANGE`.

## 5. Overview Statistic Definitions

Counts are computed directly in PostgreSQL using `COUNT` and `SUM(CASE ...)`. Individual `execution_attempts` are never double-counted as logical executions.

| Field | Definition |
| --- | --- |
| `total_agents` | Total rows in `agents` |
| `active_agents` | Agents where `status = 'ACTIVE'` |
| `inactive_agents` | Agents where `status != 'ACTIVE'` (`SUSPENDED`, `REVOKED`) |
| `total_actions` | Total rows in `action_requests` |
| `actions_awaiting_approval` | Actions where `status = 'AWAITING_APPROVAL'` |
| `actions_approved` | Actions where `status = 'APPROVED'` |
| `actions_rejected` | Actions where `status = 'REJECTED'` |
| `actions_executing` | Actions where `status = 'EXECUTING'` |
| `actions_escalated` | Actions where `status = 'ESCALATED'` |
| `successful_executions` | Executions where `status = 'SUCCEEDED'` |
| `failed_executions` | Executions where `status = 'FAILED'` |
| `unknown_executions` | Executions where `status = 'UNKNOWN'` |
| `pending_recovery_decisions` | Recovery decisions where `status = 'PENDING'` |

## 6. Sanitization & Security Rules

All responses pass through strict allowlisted DTOs. The following fields are **never** returned:

- `key_hash`, `key_prefix`, raw API keys, `API_KEY_PEPPER`, `REVIEWER_API_KEY`, `Authorization` headers
- Caller `action_requests.idempotency_key` and internal `executions.idempotency_key`
- Verification/reconciliation `claim_token`
- `requested_payload`, `context`, full `policy_snapshot` rules, `risk_assessments.factors`
- `executions.result`, `executions.error`, `execution_attempts.request_metadata`, `response_metadata`, `error_message`
- Unsanitized `audit_events.event_data` (including `safe_summary`, raw blobs, and strings longer than 128 characters)

`external_reference` values are emitted only when matching `^[A-Za-z0-9._:/-]{1,128}$`. `audit_events.event_data` is filtered through `_ALLOWED_AUDIT_KEYS` in `app/modules/dashboard/filters.py`; list values for `checked_fields` and `reason_codes` are capped at 20 items matching `^[A-Za-z0-9._:-]{1,128}$` via `fullmatch`, and `discrepancies` keeps only `{field_name, reason_code}` pairs.

## 7. Example Requests

```http
GET /api/v1/dashboard/overview HTTP/1.1
X-Reviewer-Key: <REVIEWER_API_KEY>
X-Reviewer-ID: ops-reviewer
```

```json
{
  "total_agents": 2,
  "active_agents": 1,
  "inactive_agents": 1,
  "total_actions": 4,
  "actions_awaiting_approval": 1,
  "actions_approved": 0,
  "actions_rejected": 0,
  "actions_executing": 1,
  "actions_escalated": 0,
  "successful_executions": 1,
  "failed_executions": 1,
  "unknown_executions": 1,
  "pending_recovery_decisions": 1
}
```

## 8. Known Limitations

- Reviewer identity uses a shared MVP `REVIEWER_API_KEY` rather than per-user OIDC/JWT + RBAC.
- Detail views cap embedded `audit_events` to the 50 most recent events; use `GET /api/v1/dashboard/audit-events` for full pagination.
- Overview and list counts are live PostgreSQL queries (no Redis caching or WebSocket streaming yet).
- No mutation endpoints are exposed under `/api/v1/dashboard`; approvals and recovery decisions continue to use their dedicated Week 3 and Week 5 endpoints.
