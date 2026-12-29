# AgentGuard

**AI Agent Safety, Execution Verification & Intelligent Recovery Middleware**

> *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis 7](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![React 18](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![TypeScript 5](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)

Repository: [github.com/VenkateshGN/Agent_Guard](https://github.com/VenkateshGN/Agent_Guard) · **Status: `RC1-READY` (not `PRODUCTION-READY`)** · **[Quick Start](docs/QUICKSTART.md)** · **[Public Release Plan](docs/release/PUBLIC_RELEASE_PLAN.md)** · **[Demo Script](docs/release/PUBLIC_DEMO_SCRIPT.md)**

---

## Overview

When AI agents interact with real business systems—refunds, payouts, billing updates, or account changes—two failure modes matter most:

1. **Executing an unsafe action** (exceeding limits, violating policy, or bypassing human oversight).
2. **Double-executing an ambiguous action** (blindly retrying after a timeout when the provider already committed the side effect).

AgentGuard sits between your AI agent and sensitive external tools as deterministic middleware built around three principles:

1. **Validate Before Execution** — Check payload safety, immutable versioned policies (default-deny), risk score (0–100), and human approval before any side effect runs.
2. **Verify After Execution** — Compare downstream provider state against AgentGuard's internal expected state instead of trusting optimistic responses.
3. **Recover Intelligently** — Distinguish definitive zero-side-effect `FAILED` from ambiguous `TIMEOUT` / `UNKNOWN`, diagnose failures from structured evidence, and reconcile before considering any retry.

**What AgentGuard is NOT:** It is not a chatbot, an LLM, an agent orchestration framework, a workflow builder, or a replacement for LangGraph or n8n. Existing agents decide *what* actions to propose; AgentGuard controls, verifies, and audits *sensitive* actions.

---

## Product Demonstration

All screenshots below were captured from the live local AgentGuard React dashboard using **strictly synthetic demonstration data** (zero real payment credentials or live provider calls).

### Main Overview Dashboard
Aggregate governance and execution metrics explicitly separating confirmed `FAILED` from ambiguous `UNKNOWN` outcomes (never double-counting retries).

![AgentGuard Overview Dashboard](docs/images/dashboard-overview.png)

### Action Governance & Execution Details
Every action captures its policy decision, deterministic risk score, human approval state, and linked execution attempt count—omitting raw payloads and internal idempotency keys via strict allowlist DTOs.

![AgentGuard Action Lifecycle Detail Panel](docs/images/action-lifecycle.png)

### Human Approval Queue
Read-only monitoring of approval requests (`APPROVED` and `PENDING`) triggered by policy rules or risk thresholds. Decisions are executed through the authorized approval API.

![AgentGuard Approvals Queue](docs/images/approvals-queue.png)

### Failure Diagnosis & Ambiguous Timeout Handling
When an execution attempt times out, AgentGuard diagnoses it deterministically from structured evidence as `NETWORK_TIMEOUT` / `POTENTIALLY_EXECUTED` and recommends `RECONCILE`—never blindly retrying.

![AgentGuard Execution Details and Failure Diagnosis](docs/images/execution-diagnosis.png)

### Recovery Center
Tracks governed recovery decisions (`RETRY`, `RECONCILE`, `COMPENSATE`, `WAIT`, `ESCALATE`, `NO_ACTION`) with explicit human approval or automatic eligibility rules.

![AgentGuard Recovery Center](docs/images/recovery-decisions.png)

### Append-Only Audit Logs
Chronological record across `AGENT`, `POLICY_ENGINE`, `SYSTEM`, `HUMAN`, and `RECOVERY_ENGINE` actors for full incident traceability.

![AgentGuard Audit Logs](docs/images/audit-logs.png)

---

## Key Features

### Implemented
- **Agent Integration Gateway** — Authenticated intake (`POST /api/v1/actions`) with caller/internal idempotency separation and conflict detection (`409`).
- **API Key & Reviewer Authentication** — Peppered HMAC-SHA256/512 agent keys (constant-time verification, provisioning CLI only) and reviewer auth modes `legacy_shared_key`, `hybrid`, and `oidc` (`APP_ENV=production` enforces `oidc` only).
- **OIDC/JWT, JWKS & RBAC** — Asymmetric `RS256`/`ES256` allowlist, RSA ≥ 2048 / EC P-256 checks, `typ` validation (`JWT`, `at+jwt`, or omitted), single-flight bounded JWKS cache (128 KiB), and 4-role RBAC (`viewer`, `reviewer`, `operator`, `admin`).
- **Safety, Policy & Risk Engines** — Strict JSON bounds and secret detection, immutable versioned policies (default-deny), and deterministic 0–100 risk scoring.
- **Human Approval Workflow** — Approval queuing, authorization, expiration, and race-safe locking.
- **Three-Phase Execution Controller** — Releases DB locks before external calls, enforces per-execution idempotency (`ag_exec_...`), and runs non-mock adapters inside a **subprocess hard-timeout isolation runner**.
- **Outcome Verification & Expected State** — Compares provider state against internally derived expected state (including refund `payment_intent_id`/`charge_id` target checks via `TARGET_MISMATCH`).
- **Failure Diagnosis & Recovery Decisions** — Closed failure taxonomy (`FailureCategory`, `FailureCertainty`), attempt-scoped reconciliation evidence, and partial-unique active recovery decisions.
- **Durable Background Worker** — PostgreSQL-backed `background_jobs` queue with `SKIP LOCKED` claims, `claim_generation` fencing, and bounded `LeaseHeartbeat` for stale scans, reconciliation, approval expiration, `WAIT` recovery, and lease maintenance.
- **Observability, Rate Limiting & Edge Hardening** — Redis 7 atomic Lua fixed-window rate limits (fail-closed on financial/approval/retry/auth-failure scopes), 1 MiB body-size limit, security headers, pagination offset cap (`10,000`), Bearer-protected Prometheus `/metrics`, public-API OpenTelemetry span redaction, structural outbound URL validation (`app/core/url_security.py`), and centralized secret/traceback redaction (`app/core/redaction.py`).
- **Python SDK & LangGraph Integration** — Standalone SDK (`sdk/python/agentguard/`) and LangGraph protected-tool wrapper (`integrations/langgraph/`).
- **Administrative Dashboard** — Read-only React 18 + TypeScript + Vite observability UI (`frontend/`) backed by 12 sanitized `/api/v1/dashboard/*` endpoints.

### Test Mode / Demo Only
- **`StripeRefundTestAdapter`** — Test Mode only (`sk_test_`/`rk_test_`); live keys are hard-rejected and the adapter is prohibited when `APP_ENV=production`.
- **`MockExecutionAdapter`** — Restricted strictly to `development` and `test`.
- **`examples/local_stripe_provider/`** — Standalone loopback Stripe-compatible provider for reproducible local scenarios.

### Deferred / Not Implemented
- Live production payment provider adapter (unsupervised real-money transactions are **not** supported).
- OIDC-only / BFF / PKCE login UI in the React dashboard.
- Fetch-time DNS resolution / IP pinning (outbound URL checks are structural).
- Multi-tenancy, optional four-eyes enforcement (`L-03`), DB-level immutability triggers (`L-01`), sensitivity aggregation / frontend redaction depth (`L-05`), worker backoff churn cleanup (`L-07`), cancel-vs-reconcile lock tightening (`L-08`), and CORS/debug prod guards (`I-01`).

---

## Architecture & Action Lifecycle

AgentGuard is organized as a modular monolith with synchronous request governance, subprocess-isolated external execution, and an asynchronous PostgreSQL-backed background worker.

```mermaid
flowchart LR
    A["External Agent (SDK / LangGraph)"] --> B["Gateway & Auth (HMAC + Rate Limit)"]
    B --> C["Safety, Policy & Risk"]
    C --> D["Human Approval (if required)"]
    D --> E["3-Phase Execution Controller"]
    E --> F["Subprocess Runner (Hard Timeout)"]
    F --> G["Verification & Diagnosis"]
    G --> H["Recovery & Worker Reconciliation"]
```

For detailed diagrams, state machines, and trust boundaries, see **[docs/architecture/README.md](docs/architecture/README.md)**:

- [System Architecture](docs/architecture/system-architecture.md) — components, module map, and sync vs. async flows
- [Action Lifecycle](docs/architecture/action-lifecycle.md) — sequence diagrams (happy path and ambiguous timeout/reconciliation)
- [Execution & Recovery State Machines](docs/architecture/execution-and-recovery.md) — `ExecutionState`, `ExecutionAttemptStatus`, `RecoveryDecisionStatus`, `BackgroundJobStatus`, and adapter capability matrix
- [Security Architecture](docs/architecture/security-architecture.md) — auth, OIDC/JWKS, RBAC, rate-limit fail modes, URL security, and secret redaction
- [Deployment Architecture](docs/architecture/deployment-architecture.md) — `docker-compose.prod.yml` and Nginx production topology

---

## Technology Stack

Verified against `pyproject.toml`, `sdk/python/pyproject.toml`, `integrations/langgraph/pyproject.toml`, `frontend/package.json`, and Docker Compose files:

| Area | Technologies |
| --- | --- |
| **Backend** | Python 3.12, FastAPI, Pydantic v2, Pydantic Settings, SQLAlchemy 2.0, Alembic, Uvicorn, HTTPX, PyJWT (`[crypto]`) |
| **Frontend** | React 18, TypeScript 5, Vite 6, Tailwind CSS 3, React Router 6, Recharts 2, Lucide React |
| **Database** | PostgreSQL 16 (`psycopg[binary]`, 12 tables, Alembic head `d7f2a9c4b1e8`) |
| **Cache & Rate Limiting** | Redis 7 (`redis-py`, atomic Lua fixed-window script) |
| **Agent Integration** | Standalone Python SDK (`agentguard-sdk`: `httpx`, `pydantic`), LangGraph (`>=0.6,<0.7` optional group `integrations`) |
| **Infrastructure** | Docker, Docker Compose, Nginx (`1.27-alpine` production reverse proxy template), `uv` |
| **Observability** | OpenTelemetry API/SDK/OTLP HTTP exporter, Prometheus (`prometheus-client`), structured JSON & redacting text logging |
| **Testing & Quality** | Pytest, Ruff (backend); Vitest, Testing Library, ESLint, `tsc` (frontend) |

---

## Repository Structure

```text
Agent_Guard/
├── alembic/                 # Database migrations (5 revisions; head d7f2a9c4b1e8)
├── app/
│   ├── core/                # Config, auth/OIDC/RBAC, rate_limit/, telemetry, redaction, url_security
│   ├── db/                  # SQLAlchemy session, base, and 12 ORM models
│   ├── modules/             # gateway, safety, policy, risk, evaluation, approvals, execution,
│   │                        # diagnosis, recovery, audit, dashboard
│   ├── workers/             # PostgreSQL SKIP LOCKED durable worker & scheduler
│   ├── cli.py               # Agent/API-key provisioning CLI
│   └── main.py              # FastAPI application entry point
├── deploy/nginx/            # Production Nginx reverse proxy template
├── docs/                    # architecture/, demo/, images/, interview/, and milestone docs
├── examples/                # python_agent/, langgraph_agent/, langgraph_refund_agent/, local_stripe_provider/
├── frontend/                # React 18 + TypeScript + Vite dashboard
├── integrations/langgraph/  # LangGraph protected-tool integration package
├── sdk/python/              # Standalone agentguard-sdk Python package
├── tests/                   # unit/ (39 files), integration/ (28 files), security/ (21 files)
├── Dockerfile.api           # Multi-stage non-root API image
├── Dockerfile.worker        # Multi-stage non-root worker image
├── docker-compose.yml       # Local PostgreSQL 16, Redis 7, and optional worker profile
└── docker-compose.prod.yml  # Production API, worker, PostgreSQL, Redis, Nginx topology
```

---

## Quick Start (Windows PowerShell)

### Prerequisites
- Python `3.12` and [`uv`](https://docs.astral.sh/uv/)
- Docker Desktop (PostgreSQL 16 and Redis 7)
- Node.js `20+` and `npm` (for the React dashboard)

### 1. Clone, Configure & Install Backend

```powershell
git clone https://github.com/VenkateshGN/Agent_Guard.git
cd Agent_Guard

# Create local environment file from template and replace placeholder values
# Required: DATABASE_URL, API_KEY_PEPPER (>= 32 chars)
# For legacy_shared_key / hybrid dashboard login, uncomment and set REVIEWER_API_KEY (>= 32 chars)
Copy-Item .env.example .env

# Install locked backend + optional LangGraph integration dependencies
uv python install 3.12
uv sync --group integrations

# Optionally install the standalone Python SDK in editable mode (after uv sync)
uv pip install -e ./sdk/python
uv run python -c "import agentguard; print('AgentGuard SDK import successful')"
```

### 2. Start PostgreSQL 16 & Redis 7 and Run Migrations

```powershell
docker compose up -d
docker compose ps   # PostgreSQL on localhost:5433, Redis on localhost:6379

# Apply all migrations (expected head: d7f2a9c4b1e8) and verify revision
uv run alembic upgrade head
uv run alembic current
```

### 3. Start Backend & Optional Worker

```powershell
# Start FastAPI API server (http://127.0.0.1:8000)
uv run uvicorn app.main:app --reload

# Optional: run durable background worker in a second terminal
uv run python -m app.workers.main
# (Or via Compose profile: docker compose --profile worker up -d)
```

### 4. Start the React Dashboard

```powershell
cd frontend
npm ci
npm run dev     # http://localhost:5173 (proxies /api, /health, /ready to 127.0.0.1:8000)
```

Sign in with your local `REVIEWER_API_KEY` and a reviewer ID (credentials remain strictly in browser tab memory).

### 5. Provision an Agent (CLI Only)

There is no public agent-registration endpoint:

```powershell
# From the repository root
uv run python -m app.cli --help
uv run python -m app.cli create-agent --name refund-agent --environment development
uv run python -m app.cli issue-key --agent-id <AGENT_UUID> --key-name dev-key --expires-days 90
uv run python -m app.cli revoke-key --key-id <KEY_UUID>
```

---

## Key Configuration Variables

Defaults verified from [`app/core/config.py`](app/core/config.py) (see `.env.example` for local templates — never commit `.env`):

| Variable | Default | Notes |
| --- | --- | --- |
| `APP_ENV` | `development` | `development`, `test`, `staging`, or `production`. |
| `DATABASE_URL` | *(required)* | PostgreSQL connection URL (`postgresql+psycopg://...`). |
| `API_KEY_PEPPER` | *(required)* | ≥ 32 chars; HMAC pepper for agent API keys. |
| `REDIS_URL` | `redis://localhost:6379/0` | `redis://` or `rediss://`; used for distributed rate limiting. |
| `RATE_LIMIT_ENABLED` | `true` | Forced `true` when `APP_ENV=production`. |
| `REVIEWER_AUTH_MODE` | `legacy_shared_key` | `legacy_shared_key`, `hybrid`, or `oidc` (`oidc` required in `production`). |
| `REVIEWER_API_KEY` | *(optional)* | ≥ 32 chars; commented out in `.env.example` (needed for `legacy_shared_key`/`hybrid`). |
| `OIDC_ISSUER` / `OIDC_AUDIENCE` / `OIDC_JWKS_URL` | *(optional)* | All three required when `REVIEWER_AUTH_MODE=oidc`. |
| `EXECUTION_TIMEOUT_SECONDS` | `10.0` | Default hard deadline for isolated external calls (`execution_isolation_enabled=true`). |
| `STRIPE_REFUND_ADAPTER_ENABLED` | `false` | Test Mode only; prohibited when `APP_ENV=production`. |
| `STRIPE_TEST_API_KEY` | *(optional)* | Must start with `sk_test_` or `rk_test_`; live keys are rejected. |
| `STRIPE_API_BASE_URL` | `https://api.stripe.com` | HTTPS required outside `development`/`test`. |
| `WORKER_ENABLED` | `true` | Controls background job processing loops. |
| `METRICS_ENABLED` / `METRICS_AUTH_TOKEN` | `false` / *(optional)* | FastAPI API `/metrics` endpoint; Bearer token (≥ 32 chars) required in `staging`/`production` when API or worker metrics are enabled. |
| `WORKER_METRICS_ENABLED` | `false` | Separate standalone worker `/metrics` HTTP server (`true` in `docker-compose.prod.yml`; requires `METRICS_AUTH_TOKEN`). |
| `WORKER_METRICS_HOST` / `WORKER_METRICS_PORT` | `127.0.0.1` / `9101` | Dedicated worker scrape listener (`0.0.0.0:9101` in `docker-compose.prod.yml`; does not share the FastAPI listener). |
| `OTEL_ENABLED` / `OTEL_ALLOW_INSECURE_HTTP` | `false` / `false` | `OTEL_ALLOW_INSECURE_HTTP` applies strictly to OTLP collectors, never OIDC or Stripe. |

---

## API Overview

| Router / Probe | Prefix / Path | Purpose |
| --- | --- | --- |
| **Gateway** | `/api/v1/agents/me`, `/api/v1/actions` | Agent identity, action intake, and action lookup. |
| **Evaluation** | `/api/v1/actions/{action_id}/evaluate`, `/evaluation`, `/risk-assessments` | Safety, policy, and deterministic risk assessment. |
| **Approvals** | `/api/v1/approvals/*` | List pending, approve, reject, and expire approvals. |
| **Execution** | `/api/v1/actions/{action_id}/execute`, `/api/v1/executions/*` | Execute, inspect attempts, sweep stale, verify, and reconcile. |
| **Diagnosis** | `/api/v1/executions/{execution_id}/diagnosis` | Read-only failure taxonomy and redacted evidence. |
| **Recovery** | `/api/v1/executions/{execution_id}/recovery-decisions`, `/api/v1/recovery-decisions/*` | Propose, approve, deny, cancel, and execute recovery decisions. |
| **Dashboard** | `/api/v1/dashboard/*` | 12 read-only, allowlist-projected observability endpoints. |
| **API Operations** | `/health`, `/ready`, `/metrics`, `/docs` | FastAPI liveness, readiness, Bearer-protected Prometheus scrape (`METRICS_ENABLED`, `METRICS_AUTH_TOKEN`), and OpenAPI docs *(disabled in `production`)*. |
| **Worker Metrics** | `GET /metrics` (port `9101` default) | Separate HTTP listener inside the standalone worker (`app/workers/metrics_server.py`), controlled by `WORKER_METRICS_ENABLED`, `WORKER_METRICS_HOST`, `WORKER_METRICS_PORT`, and `METRICS_AUTH_TOKEN`. |

---

## SDK, LangGraph & End-to-End Demo

- **Python SDK:** [`sdk/python/`](sdk/python/agentguard/) (`agentguard-sdk`) — see [Week 6 Python SDK](docs/week6-python-sdk.md).
- **LangGraph Integration:** [`integrations/langgraph/`](integrations/langgraph/) — see [Week 6 LangGraph Integration](docs/week6-langgraph-integration.md).
- **LangGraph Refund Agent Example:** [`examples/langgraph_refund_agent/README.md`](examples/langgraph_refund_agent/README.md) — isolated agent holding only `AGENTGUARD_BASE_URL` and `AGENTGUARD_API_KEY` (zero Stripe or DB credentials).
- **Windows PowerShell Demo Guide:** [docs/week8-end-to-end-demo-guide.md](docs/week8-end-to-end-demo-guide.md) (and [architecture notes](docs/week8-end-to-end-demo-architecture.md)) using the local loopback Stripe-compatible provider (`examples/local_stripe_provider/`):
  1. **Scenario A — Successful refund:** Approved refund executes once (`ActionRequest = COMPLETED`, `Execution = SUCCEEDED`, verification outcome = `VERIFIED`).
  2. **Scenario B1 — Timeout with known reference:** Hard timeout leaves `Execution = UNKNOWN` (attempt `TIMEOUT`). Reconciliation fetches the known refund ID and resolves true state with zero duplicate side effects.
  3. **Scenario B2 — Timeout with unknown reference:** Lost `POST` response (`external_reference = NULL`) cannot be proven absent on Stripe (`supports_authoritative_absence = False`). AgentGuard stays `UNKNOWN` and escalates safely instead of blind-retrying.
- **Demo Video Storyboard & Portfolio Package:** [docs/demo/README.md](docs/demo/README.md) — timestamped storyboard, narration script, and portfolio copy *(no `.mp4` video file is included in this repository)*.

---

## Testing & Verification

```powershell
# Backend (from repo root; requires healthy PostgreSQL 16 and Redis 7)
uv run ruff check .
uv run ruff format --check .
uv run alembic current
uv run pytest -q -rs

# Frontend
cd frontend
npm run typecheck
npm run lint
npm run test
npm run build
cd ..
```

- **Test layout:** `39` unit test files, `28` integration test files, and `21` security test files under `tests/`, plus frontend Vitest suites under `frontend/src/test/`.
- **Latest verified full backend run (local, `week10-production-hardening` / `c38acaf`):** `791 passed, 1 skipped, 1 warning` (only the opt-in live Stripe Test Mode test was skipped).

> Passing tests verify implemented contracts and safety invariants in local/test environments; they do not by themselves certify readiness for unsupervised production financial traffic.

---

## Security & Production Limitations

- **Deterministic control plane:** Policy matching, risk scoring, RBAC, approval checks, execution locking, and recovery eligibility are strictly deterministic code. LLMs never authorize actions or retries.
- **No blind retries / no universal exactly-once claim:** AgentGuard prevents accidental duplicate calls through idempotency separation, subprocess hard timeouts, fail-closed `UNKNOWN` handling, and conservative adapter capabilities. Providers without authoritative absence lookup (including Stripe) escalate rather than auto-retry when a reference is unknown.
- **Test Mode boundary:** `StripeRefundTestAdapter` hard-rejects live keys (`sk_live_`/`rk_live_`) and is blocked when `APP_ENV=production`. AgentGuard is **not** approved for unsupervised real-money production transactions.
- **Dashboard authentication:** The React login UI currently supports `legacy_shared_key` and `hybrid` modes only. OIDC-only login and BFF/PKCE are not implemented in the frontend, and `docker-compose.prod.yml` does not include a frontend or `oauth2-proxy` container.
- **Outbound URL validation:** `app/core/url_security.py` performs structural checks on operator-configured URLs (`oidc_issuer`, `oidc_jwks_url`, `stripe_api_base_url`, `otel_exporter_otlp_endpoint`). `OTEL_ALLOW_INSECURE_HTTP` applies strictly to internal OTLP collectors and never weakens OIDC or Stripe. Fetch-time DNS resolution / IP pinning is deferred.
- **External infrastructure:** Running the full platform requires PostgreSQL 16, Redis 7, and (in production) an external OIDC identity provider, TLS certificates, and Prometheus/OTLP collectors. See [docs/production-deployment-guide.md](docs/production-deployment-guide.md).

---

## Project Status & Roadmap

| Milestone | Status | Summary |
| --- | --- | --- |
| **Week 1** | Implemented & Merged | Foundation, Pydantic Settings, SQLAlchemy 2.0, PostgreSQL 16 + Redis 7 Compose, migrations `0001`–`0003`. |
| **Week 2** | Implemented & Merged | Peppered HMAC API keys, Agent Gateway, append-only `AuditRepository`, provisioning CLI. |
| **Week 3** | Implemented & Merged | Safety Engine, Policy Evaluator, Risk Scorer, Evaluation Orchestrator, Human Approval Manager ([docs](docs/week3-architecture.md)). |
| **Week 4** | Implemented & Merged | Three-phase Execution Controller, Outcome Verification, Stale-Attempt Detection, Reconciliation ([docs](docs/week4-execution-architecture.md)). |
| **Week 5** | Implemented & Merged | Failure Diagnosis Engine, Recovery Policy Evaluator, `RecoveryDecisionService`, migration `0004`, E2E recovery tests. |
| **Week 6** | Implemented & Merged | Python SDK, LangGraph integration, 12 dashboard APIs, React + TypeScript dashboard. |
| **Week 7** | Implemented & Merged | OIDC/JWT + RBAC, subprocess isolation, `StripeRefundTestAdapter` (Test Mode), Redis rate limiting, durable worker (migration `d7f2a9c4b1e8`), OpenTelemetry/Prometheus, prod Docker docs. |
| **Week 8** | Implemented & Merged (`f12d11b`) | LangGraph refund agent example, loopback Stripe-compatible provider, Scenarios A / B1 / B2, unified lifecycle timeline, PowerShell demo guide. |
| **Week 9 (Steps 9A–9I)** | Merged via PR #2 | Reproducibility docs, Phases 1–3C security & reliability hardening, architecture diagrams, screenshots, demo storyboard package, interview guides, and README/license polish. |
| **Week 10 (CI & Hardening)** | PRs #3–#4 Merged; `c38acaf` Local | GitHub Actions CI, `uv:0.12.23` Docker alignment, trusted-proxy Option B (`--no-proxy-headers`), Redis ACL secrets, Compose resilience, PostgreSQL timeouts, worker metrics bounds, runtime hardening (`no-new-privileges`, `cap_drop: ALL`, `read_only`). |
| **Week 11 (RC1 Acceptance)** | Committed (`94950ce`) | Clean-checkout reproducibility, 5-service live acceptance, scenario verification, and release artifacts under `docs/release/` (`791 passed, 1 skipped`). |
| **Week 12 (Public Release DX)** | Local Branch (`week12-public-release`) | Public release plan, quick start, 5–8 min demo script, developer architecture maps, runnable `examples/public-release/` scripts, and post-RC1 roadmap. |
| **Future / Deferred** | Planned / Deferred | Live production provider adapter, OIDC/BFF dashboard login, multi-tenancy, four-eyes option (`L-03`), DB immutability triggers (`L-01`), image digest pinning (`PH-16`), managed backups/PITR (`PH-19`), Redis fail-open review (`PH-20`), DNS/IP pinning (`PH-21`), and minor hardening (`L-05`, `L-07`, `L-08`, `I-01`). |

---

## Documentation Index

### Canonical Guides
- [Developer Quick Start](docs/QUICKSTART.md)
- [Architecture Documentation Index](docs/architecture/README.md) ([System Overview](docs/architecture/agentguard-system-overview.md) · [Failure Reconciliation](docs/architecture/failure-reconciliation.md))
- [Production Deployment Guide](docs/production-deployment-guide.md)
- [Public-Release SDK Examples](examples/public-release/README.md)
- [Week 8 End-to-End Demo Guide (Windows PowerShell)](docs/week8-end-to-end-demo-guide.md)
- [Demo Video Storyboard & Portfolio Package](docs/demo/README.md) *(storyboard/script only; no `.mp4` included)*
- [Technical Interview Preparation Guide](docs/interview/README.md)
- [External LangGraph Refund Agent Example](examples/langgraph_refund_agent/README.md)

### Release Artifacts (`v0.1.0-rc.1` Candidate)
- [Public Release Plan](docs/release/PUBLIC_RELEASE_PLAN.md)
- [Public Demo Script (5–8 Min)](docs/release/PUBLIC_DEMO_SCRIPT.md)
- [Post-RC1 Production Roadmap](docs/release/POST_RC1_ROADMAP.md)
- [RC1 Acceptance Report](docs/release/RC1_ACCEPTANCE_REPORT.md) · [Checklist](docs/release/RC1_DEPLOYMENT_CHECKLIST.md) · [Known Limitations](docs/release/RC1_KNOWN_LIMITATIONS.md) · [Test Evidence](docs/release/RC1_TEST_EVIDENCE.md)

### Historical Design & Milestone Notes
- [Week 8 End-to-End Demo Architecture](docs/week8-end-to-end-demo-architecture.md)
- [Week 7 Production Readiness Architecture](docs/week7-production-readiness-architecture.md)
- [Week 7 Final Hardening Review](docs/week7-production-readiness-final-review.md)
- [Week 6 Final Integration Review](docs/week6-final-integration-review.md)
- [Week 6 Python SDK](docs/week6-python-sdk.md)
- [Week 6 LangGraph Integration](docs/week6-langgraph-integration.md)
- [Week 6 Dashboard Backend](docs/week6-dashboard-backend.md)
- [Week 6 Dashboard Frontend](docs/week6-dashboard-frontend.md)
- [Week 4 Execution, Verification & Crash Recovery](docs/week4-execution-architecture.md)
- [Week 3 Safety, Policy, Risk & Approvals](docs/week3-architecture.md)

---

## Contributing & License

- **License:** Licensed under the **Apache License, Version 2.0** (`Apache-2.0`), `Copyright 2026 Venkatesha G N`. See the repository `LICENSE` file and the official [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) text. Third-party dependencies remain governed by their own respective licenses.
- **Contributing:** No standalone `CONTRIBUTING.md` is currently present. If opening a pull request, keep changes focused, preserve existing safety/recovery invariants, avoid committing secrets or `.env`, and run backend (`ruff check .`, `ruff format --check .`, `pytest -q -rs`) and frontend (`npm run typecheck`, `npm run lint`, `npm run test`, `npm run build`) checks.
