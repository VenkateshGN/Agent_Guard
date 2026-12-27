# High-Level System Architecture

AgentGuard is a **modular monolith** built with FastAPI, Pydantic v2, synchronous SQLAlchemy 2.0, PostgreSQL 16, and Redis 7. External AI agents submit proposed actions through the AgentGuard REST API (typically via the Python SDK or LangGraph wrapper). Deterministic backend modules validate, authorize, execute, verify, diagnose, and govern recovery—never delegating security or retry decisions to an LLM.

## System Context & Component Diagram

```mermaid
flowchart LR
    subgraph ExternalClients["External Callers (Untrusted)"]
        LG["LangGraph Agents\n(integrations/langgraph/)"]
        PY["Custom Python / n8n Agents\n(REST or SDK)"]
        SDK["AgentGuard Python SDK\n(sdk/python/agentguard/)"]
        UI["React + TS Dashboard\n(frontend/)"]
        LG --> SDK
        PY --> SDK
    end

    subgraph Edge["HTTP Edge & Auth (Synchronous)"]
        MW["ASGI Middleware\nSecurityHeaders + BodyLimit (1 MiB)\n+ Correlation ID / OTel Span"]
        AUTH["Auth & RBAC\nAgent HMAC-SHA256/512\nReviewer Legacy/Hybrid/OIDC JWT"]
        RL["DistributedRateLimiter\n(Redis Lua Fixed-Window)"]
        GW["FastAPI Routers (/api/v1/*)\ngateway, evaluation, approvals,\nexecution, diagnosis, recovery, dashboard"]
    end

    subgraph SyncCore["Governance & Execution Modules (Synchronous)"]
        SAFE["Safety Engine\n(app/modules/safety/)"]
        POL["Policy Engine\n(app/modules/policy/)"]
        RISK["Risk Scorer\n(app/modules/risk/)"]
        APPV["Human Approval Manager\n(app/modules/approvals/)"]
        EXEC["Execution Controller\n(app/modules/execution/)"]
        VER["Outcome Verification\n(verification.py + expected_state.py)"]
        DIAG["Failure Diagnosis Engine\n(app/modules/diagnosis/)"]
        REC["Recovery Policy & Service\n(app/modules/recovery/)"]
        AUDIT["Append-Only AuditRepo\n(app/modules/audit/)"]
        REG["AdapterRegistry\nbuild_adapter_registry(settings)"]
    end

    subgraph Isolation["Isolated Execution Boundary"]
        PROC["SubprocessExecutionRunner\n(isolation/runner.py + worker.py)\nHard Timeout + Bounded IPC"]
    end

    subgraph AsyncWorker["Background Worker (Asynchronous)"]
        WRK["WorkerRunner & DurableScheduler\n(app/workers/main.py)\nSKIP LOCKED + LeaseHeartbeat"]
        RECON["ReconciliationService &\nStaleAttemptDetector"]
    end

    subgraph Data["Persistent State & Cache"]
        PG["PostgreSQL 16 (Source of Truth)\n12 Tables / Alembic d7f2a9c4b1e8"]
        RD["Redis 7\nRate-Limit Counters Only"]
    end

    subgraph ExternalSystems["External Services"]
        IDP["External OIDC IdP\n(JWKS Endpoint)"]
        PROV["External Provider API\nStripe Test Mode (non-prod only)"]
        DEMO["Local Stripe Demo Provider\n(examples/local_stripe_provider/\ndev/test loopback only)"]
        OBS["Observability\nOTLP Collector & Prometheus"]
    end

    SDK -->|"HTTPS + Bearer ag_..."| MW
    PY -.->|"HTTPS + Bearer ag_..."| MW
    UI -->|"HTTPS + Reviewer Headers/JWT"| MW

    MW --> AUTH
    AUTH --> RL
    RL --> GW
    AUTH -->|"JWT Verify (cached JWKS)"| IDP
    RL <-->|"Atomic Lua Script"| RD

    GW --> SAFE --> POL --> RISK --> APPV
    GW --> EXEC
    GW --> VER
    GW --> DIAG
    GW --> REC
    EXEC --> REG
    VER --> REG
    EXEC -->|"Non-mock adapters"| PROC
    PROC -->|"HTTPS (follow_redirects=False)"| PROV
    PROC -.->|"HTTP (dev/test only)"| DEMO
    VER -->|"GET lookup"| PROV

    SAFE & POL & RISK & APPV & EXEC & VER & DIAG & REC & AUDIT --> PG
    WRK <-->|"Claim / Fence / Audit"| PG
    WRK --> RECON
    RECON --> REG
    RECON -->|"GET lookup (known ref)"| PROV
    WRK -->|"expire_overdue()"| APPV

    MW -.->|"Redacted Spans / Metrics"| OBS
    WRK -.->|"Bearer-protected /metrics"| OBS
```

## Module Map (Actual Repository Layout)

| Layer | Module Path | Responsibility |
| --- | --- | --- |
| **API Routers** | `app/modules/*/router.py` | Seven routers mounted in `app/main.py`: `gateway`, `evaluation`, `approvals`, `execution`, `diagnosis`, `recovery`, and `dashboard`. |
| **Core Infrastructure** | `app/core/` | `config.py` (Pydantic Settings), `enums.py`, `oidc.py`, `rbac.py`, `security.py`, `http_middleware.py`, `pagination.py`, `url_security.py`, `redaction.py`, `logging.py`, `metrics.py`, `telemetry.py`, `rate_limit/`. |
| **Governance Pipeline** | `app/modules/{safety,policy,risk,evaluation,approvals}/` | Schema/secret safety checks, versioned policy matching (default-deny), deterministic 0–100 risk scoring, orchestration, and human approval workflow. |
| **Execution & Verification** | `app/modules/execution/` | Three-phase execution controller, expected-state builder, verification service, stale-attempt detector, reconciliation service, adapter registry, and subprocess isolation (`isolation/`). |
| **Diagnosis & Recovery** | `app/modules/{diagnosis,recovery}/` | Evidence-based failure classification (`FailureCategory`, `FailureCertainty`), recovery eligibility evaluation, and `RecoveryDecisionService`. |
| **Background Worker** | `app/workers/` | PostgreSQL-backed `background_jobs` queue with `DurableScheduler`, `SKIP LOCKED` claims, `claim_generation` fencing, `LeaseHeartbeat` (bounded by `worker_max_job_lifetime_seconds`), and explicit allowlist job handlers (`job_handlers.py`). |
| **Observability & Audit** | `app/modules/{audit,dashboard}/` | Append-only `audit_events` repository and 12 read-only dashboard observability endpoints with strict allowlist projection. |
| **Database** | `app/db/models/`, `alembic/versions/` | 12 PostgreSQL tables managed by 5 Alembic migrations (head: `d7f2a9c4b1e8`). |
| **Client Integrations** | `sdk/python/agentguard/`, `integrations/langgraph/`, `examples/` | Standalone Python SDK, LangGraph protected-tool wrapper, standalone refund agent example, and loopback Stripe-compatible test provider. |

## Synchronous vs. Asynchronous Boundaries

- **Synchronous request path (`api` process):** Handles HTTP ingress, middleware guards, authentication, Redis rate limiting, action intake, safety/policy/risk evaluation, human approval decisions, three-phase execution (with DB transactions released before any external provider call), post-execution verification, read-only diagnosis, recovery decision management, and dashboard reads.
- **Asynchronous worker path (`worker` process):** Never calls `adapter.execute()` and never generates outbound idempotency keys. Runs only five allowlisted job types (`BackgroundJobType`): `STALE_EXECUTION_SCAN`, `UNKNOWN_EXECUTION_RECONCILIATION`, `APPROVAL_EXPIRATION`, `WAIT_RECOVERY`, and `WORKER_MAINTENANCE`.
- **Subprocess isolation boundary:** Both API and worker use `build_adapter_registry(get_settings())`. Real external adapters (such as `StripeRefundTestAdapter`, which omits `is_in_process_mock`) execute inside `SubprocessExecutionRunner` with compact UTF-8 JSON IPC (`MAX_JSON_DEPTH = 32`) and hard termination on timeout or output overflow.

## Implemented vs. Non-Production / Deferred Components

- **Demo / Test only:** `MockExecutionAdapter` (restricted to `development`/`test`), `StripeRefundTestAdapter` (Test Mode only; hard-blocked in `production`), and `examples/local_stripe_provider/` (standalone loopback mock server).
- **Dashboard:** Implemented as a read-only React 18 + Vite observability app (`frontend/`); it is **not** bundled as a service in `docker-compose.prod.yml` and currently expects `legacy_shared_key` or `hybrid` reviewer authentication.
- **Deferred:** Multi-tenant isolation, optional four-eyes enforcement (`L-03`), DB immutability triggers (`L-01`), and live production payment adapters.
