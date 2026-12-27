# AgentGuard

**AI Agent Safety, Execution Monitoring and Intelligent Recovery Middleware**

> *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

AgentGuard independently evaluates AI agent actions before execution, verifies actual outcomes after execution, diagnoses failures deterministically, and governs safe recovery strategies.

## Current Status: Weeks 1–8 Merged to `master` (PR #1, `f12d11b`)

| Milestone | Status | Summary |
| --- | --- | --- |
| **Week 1** | Committed (`cec079a`) | Repository/runtime foundation, Python `3.12` + `uv`, Pydantic Settings, synchronous SQLAlchemy 2.0, PostgreSQL 16 + Redis 7 Docker Compose, `/health` & `/ready`, 11 core ORM models, Alembic migrations `0001`–`0003`. |
| **Week 2** | Committed (`0c25df3`, `10b34c6`) | Peppered HMAC-SHA256 API keys, Agent Integration Gateway (`/api/v1/agents/me`, `/api/v1/actions`), append-only `AuditRepository`, security hardening, and provisioning CLI (`app/cli.py`). |
| **Week 3** | Committed (`8f230b2`) | Action Safety, Policy Evaluation, Risk Assessment, Evaluation Orchestrator, and Human Approval Manager ([docs/week3-architecture.md](docs/week3-architecture.md)). |
| **Week 4** | Committed (`3594a4a`) | Three-phase Execution Controller, Outcome Verification, Stale-Attempt Detection, and Reconciliation ([docs/week4-execution-architecture.md](docs/week4-execution-architecture.md)). |
| **Week 5** | Committed (`fcc0fae`) | Migration `0004` (`c4d9e8f1a2b3`), deterministic Failure Diagnosis Engine (`app/modules/diagnosis/`), Recovery Policy Evaluator & `RecoveryDecisionService` (`app/modules/recovery/`), cancellation-race fix, reconciliation completion hook, and E2E failure-injection suite. |
| **Week 6** | Pushed (`439f936`–`e900dfd`) | Standalone Python SDK (`sdk/python/agentguard/`), LangGraph integration (`integrations/langgraph/`), 12 read-only dashboard APIs (`/api/v1/dashboard/*`), and React + TypeScript + Vite dashboard (`frontend/`). |
| **Week 7** | Pushed (`0729abc`–`90789d4`) | OIDC/JWT + RBAC, subprocess hard-timeout isolation, `StripeRefundTestAdapter` (Test Mode only), Redis distributed rate limiting, durable PostgreSQL background worker (`background_jobs`, migration `d7f2a9c4b1e8`), OpenTelemetry + Prometheus, and Docker deployment docs. |
| **Week 8** | Merged via PR #1 (`f12d11b`) | E2E architecture ([docs/week8-end-to-end-demo-architecture.md](docs/week8-end-to-end-demo-architecture.md)), external LangGraph refund agent (`examples/langgraph_refund_agent/`), API/worker registry consistency fix, deterministic loopback Stripe-compatible provider (`examples/local_stripe_provider/`), Scenarios A / B1 / B2, unified chronological dashboard timeline, and PowerShell demo guide ([docs/week8-end-to-end-demo-guide.md](docs/week8-end-to-end-demo-guide.md)). Backend regression verified at `577 passed, 1 skipped` (opt-in live Stripe Test Mode). `week8-e2e-showcase` preserved at `d645251`. |

> **Reliability & Security Note:** AgentGuard does **not** claim universal guaranteed exactly-once execution across arbitrary external systems. It prevents accidental duplicate calls via caller/internal idempotency separation, isolated subprocess hard timeouts, fail-closed `UNKNOWN` handling, conservative adapter capabilities (`supports_authoritative_absence = False` for Stripe), reconciliation before retry, and safe escalation when outcomes cannot be proven. Live Stripe keys (`sk_live_` / `rk_live_`) are hard-rejected.

## Architecture Overview

- **Backend (modular monolith):** FastAPI, Pydantic v2, synchronous SQLAlchemy 2.0, Alembic (`d7f2a9c4b1e8`, 12 tables), PostgreSQL 16 (host port `5433`), Redis 7 (distributed Lua fixed-window rate limiting, port `6379`).
- **Execution & Recovery:** Subprocess-isolated execution runner (`app/modules/execution/isolation/`), `StripeRefundTestAdapter` (Test Mode only), dynamic settings-driven `build_adapter_registry(get_settings())` shared across API routers and the durable PostgreSQL worker (`app/workers/main.py`).
- **External Integrations:** Python SDK (`sdk/python/agentguard/`), LangGraph wrapper (`integrations/langgraph/`), external refund agent (`examples/langgraph_refund_agent/`), and deterministic local Stripe-compatible test provider (`examples/local_stripe_provider/`).
- **Admin Dashboard:** React 18, TypeScript, Vite 6, Tailwind CSS 3, Recharts 2, React Router 6, Lucide React (`frontend/`). Read-only observability with unified chronological `ACTION` + `EXECUTION` lifecycle timeline and explicit `UNKNOWN` vs `FAILED` vs `TIMEOUT` vs `VERIFIED` state semantics.

See [docs/week8-end-to-end-demo-guide.md](docs/week8-end-to-end-demo-guide.md) for the complete Windows PowerShell end-to-end demo walkthrough.

### Architecture Diagrams & Deep Dives

See [docs/architecture/README.md](docs/architecture/README.md) for the full architecture index and implementation honesty matrix:

- [System Architecture](docs/architecture/system-architecture.md) — high-level components, trust boundaries, and sync vs. async flows
- [Action Lifecycle](docs/architecture/action-lifecycle.md) — sequence diagram covering happy path and ambiguous timeout/reconciliation
- [Execution & Recovery State Machines](docs/architecture/execution-and-recovery.md) — `ExecutionState`, `ExecutionAttemptStatus`, `RecoveryDecisionStatus`, and `BackgroundJobStatus`
- [Security Architecture](docs/architecture/security-architecture.md) — auth, OIDC/JWKS, RBAC, rate limiting, URL validation, and secret redaction
- [Deployment Architecture](docs/architecture/deployment-architecture.md) — `docker-compose.prod.yml` and Nginx production topology

## Local Setup (Windows PowerShell)

### 1. Backend & Infrastructure

```powershell
# Copy environment template and configure DATABASE_URL, API_KEY_PEPPER, REVIEWER_API_KEY
Copy-Item .env.example .env

# Install backend dependencies with uv (Python 3.12).
# Plain `uv sync` installs the minimal core backend; `--group integrations` adds locked
# optional dependencies (including LangGraph) required for the full pytest suite.
uv python install 3.12
uv sync --group integrations

# Start PostgreSQL 16 (localhost:5433) and Redis 7 (localhost:6379)
docker compose up -d
docker compose ps

# Apply migrations to a fresh or outdated database, then verify the active Alembic revision
uv run alembic upgrade head
uv run alembic current

# Start FastAPI
uv run uvicorn app.main:app --reload
```

> `uv run alembic upgrade head` applies all pending migrations (expected head: `d7f2a9c4b1e8`, 12 tables). `uv run alembic current` verifies the resulting database revision.
>
> **Optional Docker Compose `worker` profile:** `docker-compose.yml` also defines an opt-in `worker` service (`docker compose --profile worker up -d worker`, container `agentguard-worker`) that runs `app.workers.main` in Docker. It is **not** required when running the worker natively with `uv run python -m app.workers.main`. It pulls the floating `ghcr.io/astral-sh/uv:python3.12-bookworm-slim` image, so GHCR registry access is required on first start.

Endpoints once running:
- Liveness: `http://127.0.0.1:8000/health`
- Readiness: `http://127.0.0.1:8000/ready`
- OpenAPI docs: `http://127.0.0.1:8000/docs`

### 2. Python SDK & LangGraph Integration

Install the editable SDK **after** `uv sync --group integrations` (running `uv sync` afterwards removes unmanaged editable packages from `.venv`):

```powershell
# 1. Sync locked backend + optional integration dependencies (including LangGraph)
uv sync --group integrations

# 2. Install the standalone SDK in editable mode (see docs/week6-python-sdk.md)
uv pip install -e ./sdk/python

# 3. Verify the editable SDK import succeeds
uv run python -c "import agentguard; print('AgentGuard SDK import successful')"
```

> See [docs/week6-final-integration-review.md](docs/week6-final-integration-review.md) for the full dependency reproducibility analysis and recommended packaging fix.

### 3. React Administrative Dashboard

```powershell
cd frontend
npm ci          # or npm install
npm run dev     # http://localhost:5173 (proxies /api, /health, /ready to 127.0.0.1:8000)
```

Sign in with your configured `REVIEWER_API_KEY` and a valid `X-Reviewer-ID`. Credentials are held strictly in memory for the current browser tab.

> **Dashboard Auth Mode Note:** The React login UI currently supports `REVIEWER_AUTH_MODE=legacy_shared_key` or `hybrid` (`X-Reviewer-Key` + `X-Reviewer-ID`). `oidc`-only mode is not yet implemented in the frontend login flow.

## Administrator Provisioning CLI

AgentGuard exposes **no** public agent-registration endpoint:

```powershell
uv run python -m app.cli --help
uv run python -m app.cli create-agent --name research-agent --environment development
uv run python -m app.cli issue-key --agent-id <AGENT_UUID> --key-name rotation-key --expires-days 90
uv run python -m app.cli revoke-key --key-id <KEY_UUID>
```

> Plaintext API keys are printed **once** immediately after commit and are never persisted or recoverable.

## Testing & Quality Checks

### Backend (requires healthy PostgreSQL 16 and `uv sync --group integrations`)

```powershell
uv run ruff check .
uv run ruff format --check .
uv run alembic current
uv run pytest -q
```

### Frontend

```powershell
cd frontend
npm run typecheck
npm run lint
npm run test
npm run build
```

## Documentation Index

- [docs/week3-architecture.md](docs/week3-architecture.md) — Safety, Policy, Risk & Human Approval
- [docs/week4-execution-architecture.md](docs/week4-execution-architecture.md) — Execution Controller, Verification & Crash Recovery
- [docs/week6-python-sdk.md](docs/week6-python-sdk.md) — Python SDK
- [docs/week6-langgraph-integration.md](docs/week6-langgraph-integration.md) — LangGraph Integration
- [docs/week6-dashboard-backend.md](docs/week6-dashboard-backend.md) — Dashboard Backend APIs
- [docs/week6-dashboard-frontend.md](docs/week6-dashboard-frontend.md) — React + TypeScript Dashboard
- [docs/week6-final-integration-review.md](docs/week6-final-integration-review.md) — Step 6E Final Integration Review & Release Readiness
- [docs/week7-production-readiness-architecture.md](docs/week7-production-readiness-architecture.md) — Week 7 Production Readiness Architecture
- [docs/week7-production-readiness-final-review.md](docs/week7-production-readiness-final-review.md) — Week 7 Final Hardening Review
- [docs/production-deployment-guide.md](docs/production-deployment-guide.md) — Docker & Nginx Production Deployment Guide
- [docs/week8-end-to-end-demo-architecture.md](docs/week8-end-to-end-demo-architecture.md) — Week 8 End-to-End Demo Architecture
- [docs/week8-end-to-end-demo-guide.md](docs/week8-end-to-end-demo-guide.md) — Week 8 Windows PowerShell Demo Guide
