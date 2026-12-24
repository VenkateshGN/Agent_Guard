# AgentGuard

**AI Agent Safety, Execution Monitoring and Intelligent Recovery Middleware**

> *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

AgentGuard independently evaluates AI agent actions before execution, verifies actual outcomes after execution, diagnoses failures deterministically, and governs safe recovery strategies.

## Current Status: Weeks 1–6 Complete (Pending Week 6 Git Checkpoint)

| Milestone | Status | Summary |
| --- | --- | --- |
| **Week 1** | Committed (`cec079a`) | Repository/runtime foundation, Python `3.12` + `uv`, Pydantic Settings, synchronous SQLAlchemy 2.0, PostgreSQL 16 + Redis 7 Docker Compose, `/health` & `/ready`, 11 core ORM models, Alembic migrations `0001`–`0003`. |
| **Week 2** | Committed (`0c25df3`, `10b34c6`) | Peppered HMAC-SHA256 API keys, Agent Integration Gateway (`/api/v1/agents/me`, `/api/v1/actions`), append-only `AuditRepository`, security hardening, and provisioning CLI (`app/cli.py`). |
| **Week 3** | Committed (`8f230b2`) | Action Safety, Policy Evaluation, Risk Assessment, Evaluation Orchestrator, and Human Approval Manager ([docs/week3-architecture.md](docs/week3-architecture.md)). |
| **Week 4** | Committed (`3594a4a`) | Three-phase Execution Controller, Outcome Verification, Stale-Attempt Detection, and Reconciliation ([docs/week4-execution-architecture.md](docs/week4-execution-architecture.md)). |
| **Week 5** | Committed (`fcc0fae`) | Migration `0004` (head `c4d9e8f1a2b3`), deterministic Failure Diagnosis Engine (`app/modules/diagnosis/`), Recovery Policy Evaluator & `RecoveryDecisionService` (`app/modules/recovery/`), cancellation-race fix, reconciliation completion hook, and E2E failure-injection suite. |
| **Week 6A** | Implemented (uncommitted) | Standalone Python SDK under `sdk/python/agentguard/` ([docs/week6-python-sdk.md](docs/week6-python-sdk.md)). |
| **Week 6B** | Implemented (uncommitted) | LangGraph protected-tool & node integration under `integrations/langgraph/` ([docs/week6-langgraph-integration.md](docs/week6-langgraph-integration.md)). |
| **Week 6C** | Implemented (uncommitted) | Read-only administrative dashboard backend APIs — 12 `GET` routes under `/api/v1/dashboard/*` ([docs/week6-dashboard-backend.md](docs/week6-dashboard-backend.md)). |
| **Week 6D** | Implemented (uncommitted) | React + TypeScript + Vite + Tailwind + Recharts administrative dashboard under `frontend/` ([docs/week6-dashboard-frontend.md](docs/week6-dashboard-frontend.md)). |
| **Week 6E** | Complete (review & docs) | Full integration review, dependency reproducibility analysis, security & production-readiness assessment ([docs/week6-final-integration-review.md](docs/week6-final-integration-review.md)). |

> **MVP Scope Note:** Execution uses an in-memory `MockExecutionAdapter` only. Shared `REVIEWER_API_KEY` authentication with caller-asserted `X-Reviewer-ID` is an MVP control (not production-grade individual identity / RBAC). `COMPENSATE` execution and scheduled `WAIT` wakeups are deferred.

## Architecture Overview

- **Backend (modular monolith):** FastAPI, Pydantic v2, synchronous SQLAlchemy 2.0, Alembic (`c4d9e8f1a2b3`), PostgreSQL 16 (host port `5433`), Redis 7 (provisioned, port `6379`).
- **External Integrations:** Python SDK (`sdk/python/agentguard/`, `httpx` + `pydantic`), LangGraph wrapper (`integrations/langgraph/`), runnable examples in `examples/`.
- **Admin Dashboard:** React 18, TypeScript, Vite 6, Tailwind CSS 3, Recharts 2, React Router 6, Lucide React (`frontend/`). Read-only observability backed by `/api/v1/dashboard/*`.

See [docs/week6-final-integration-review.md](docs/week6-final-integration-review.md) for the complete end-to-end Mermaid architecture diagram and release readiness assessment.

## Local Setup (Windows PowerShell)

### 1. Backend & Infrastructure

```powershell
# Copy environment template and configure DATABASE_URL, API_KEY_PEPPER, REVIEWER_API_KEY
Copy-Item .env.example .env

# Install backend dependencies with uv (Python 3.12)
uv python install 3.12
uv sync

# Start PostgreSQL 16 (localhost:5433) and Redis 7 (localhost:6379)
docker compose up -d
docker compose ps

# Apply migrations and verify Alembic head
uv run alembic current

# Start FastAPI
uv run uvicorn app.main:app --reload
```

Endpoints once running:
- Liveness: `http://127.0.0.1:8000/health`
- Readiness: `http://127.0.0.1:8000/ready`
- OpenAPI docs: `http://127.0.0.1:8000/docs`

### 2. Python SDK & LangGraph Integration

```powershell
# Install the SDK in editable mode (see docs/week6-python-sdk.md)
uv pip install -e ./sdk/python

# Install locked optional integration dependencies (including LangGraph) reproducibly.
# Plain `uv sync` keeps core backend minimal; `--group integrations` adds LangGraph.
uv sync --group integrations
```

> See [docs/week6-final-integration-review.md](docs/week6-final-integration-review.md) for the full dependency reproducibility analysis and recommended packaging fix.

### 3. React Administrative Dashboard

```powershell
cd frontend
npm ci          # or npm install
npm run dev     # http://localhost:5173 (proxies /api, /health, /ready to 127.0.0.1:8000)
```

Sign in with your configured `REVIEWER_API_KEY` and a valid `X-Reviewer-ID`. Credentials are held strictly in memory for the current browser tab.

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

### Backend (requires healthy PostgreSQL 16)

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
