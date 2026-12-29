# AgentGuard System Overview (Developer Guide)

A single developer-friendly map of AgentGuard's implemented architecture, data stores, and planned capabilities. For deeper module internals, see [README.md](README.md).

## End-to-End Component Flow

```mermaid
flowchart TD
    AG["External AI Agent (Python SDK / LangGraph)"] --> GW["Gateway & Auth (HMAC API Key + Redis 7 Rate Limit)"]
    GW --> EV["Deterministic Evaluation (Safety -> Policy -> Risk)"]
    EV -->|"DENY"| AUD["Append-Only Audit Trail (PostgreSQL 16)"]
    EV -->|"REQUIRE_APPROVAL"| AP["Human Approval Queue (OIDC/RBAC or Legacy Key)"]
    AP -->|"APPROVED"| EC["3-Phase Execution Controller"]
    EV -->|"ALLOW"| EC
    EC -->|"Phase 1: Commit EXECUTING + ag_exec_key"| PG["PostgreSQL 16 (12 ORM Tables)"]
    EC -->|"Phase 2: No DB Locks Held"| ISO["Subprocess Hard-Timeout Runner & Adapter"]
    ISO -->|"Phase 3: Finalize SUCCEEDED"| VER["OutcomeVerificationService"]
    ISO -->|"Phase 3: Timeout / Crash / UNKNOWN"| DIAG["FailureDiagnosisService"]
    DIAG --> REC["ReconciliationService & Recovery Decisions"]
    WRK["Durable Worker (SKIP LOCKED + claim_generation)"] -->|"Stale Scan, Recon, Expiry"| PG
    VER --> AUD
    REC --> AUD
    UI["React Dashboard (Read-Only, 12 Sanitized DTOs)"] --> API["FastAPI Dashboard API (/api/v1/dashboard/*)"]
    API --> PG
```

## Storage Responsibilities

| Store | Implemented Responsibilities | Never Used For |
|---|---|---|
| **PostgreSQL 16** | Source of truth: agents, API key hashes, immutable versioned policies, permissions, actions, risk assessments, approvals, executions, attempts, recovery decisions, audit events, `background_jobs`. | Raw plaintext API keys or unredacted provider credentials. |
| **Redis 7** | Distributed atomic Lua fixed-window rate limiting (`closed` on financial/approval/retry/auth-failure scopes; `open` on reads/diagnosis). | Durable execution state, job queues, or idempotency truth. |

## Implemented vs. Planned Capabilities

| Capability | Status |
|---|---|
| Agent gateway, peppered HMAC-SHA256/512 auth, caller/execution idempotency separation | **Implemented** |
| Safety checks, default-deny immutable policies, deterministic 0–100 risk scoring | **Implemented** |
| Human approval queue, race-safe locking, worker expiration | **Implemented** |
| 3-phase Execution Controller & subprocess hard-timeout isolation | **Implemented** |
| `MockExecutionAdapter` (dev/test) & `StripeRefundTestAdapter` (Test Mode only) | **Implemented** |
| Post-execution verification, closed failure taxonomy, reconciliation, recovery decisions | **Implemented** |
| Durable `background_jobs` worker, `claim_generation` fencing, bounded `:9101/metrics` | **Implemented** |
| OIDC/JWT + 4-role RBAC backend (`viewer`, `reviewer`, `operator`, `admin`) | **Implemented** |
| Read-only React dashboard (`legacy_shared_key` / `hybrid` in-memory login) | **Implemented** |
| Live production payment adapter | **Planned (not implemented)** |
| Browser OIDC / BFF / PKCE SSO login (`oauth2-proxy`) | **Planned (not implemented)** |
| Fetch-time DNS/IP pinning (`PH-21`), image digest pinning (`PH-16`), managed HA/PITR (`PH-19`) | **Deferred** |
| Multi-tenancy & DB-level immutability triggers (`L-01`) | **Deferred** |

See also: [Action Lifecycle](action-lifecycle.md) · [Failure Reconciliation](failure-reconciliation.md) · [Execution & Recovery](execution-and-recovery.md) · [Security Architecture](security-architecture.md) · [Deployment Architecture](deployment-architecture.md).
