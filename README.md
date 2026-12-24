# AgentGuard

**AI Agent Safety, Execution Monitoring and Intelligent Recovery Middleware**

> *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

AgentGuard evaluates AI agent actions before execution, verifies actual outcomes after execution, diagnoses failures, and determines safe recovery strategies.

## Current Milestone: Week 4 — Complete (Execution Controller, Outcome Verification & Crash Recovery)

Completed milestones:
- **Week 1 (committed `cec079a`):** Repository/runtime foundation, Python `3.12` + `uv`, Pydantic Settings, synchronous SQLAlchemy 2.0, PostgreSQL 16 + Redis 7 Docker Compose, `/health` & `/ready`, 11 core ORM models, Alembic migrations `0001`–`0003` (head `ff0546ee56fe`).
- **Week 2 (committed `0c25df3`, `10b34c6`):** Security foundation (peppered HMAC-SHA256 API keys), Agent Integration Gateway (`/api/v1/agents/me`, `/api/v1/actions`), append-only `AuditRepository`, security hardening, and administrator provisioning CLI (`app/cli.py`).
- **Week 3 (committed `8f230b2` — see [docs/week3-architecture.md](docs/week3-architecture.md)):**
  - Action Safety Engine (`app/modules/safety/`), Policy Evaluation Engine (`app/modules/policy/`), Risk Assessment Engine (`app/modules/risk/`), Evaluation Orchestrator (`app/modules/evaluation/`), and Human Approval Manager (`app/modules/approvals/`).
- **Week 4 (Steps 4A–4D, pending commit — see [docs/week4-execution-architecture.md](docs/week4-execution-architecture.md)):**
  - **Execution Controller (`app/modules/execution/`):** Three-phase execution outside DB transactions, explicit 5-flag `AdapterCapabilities`, deterministic `MockExecutionAdapter`, internal provider idempotency keys, agent-scoped execution APIs (`/api/v1/actions/{action_id}/execute`, `/execution`, `/execution/attempts`, `/api/v1/executions`).
  - **Outcome Verification & Crash Recovery:** Deterministic expected-state builder, persistent claim leases & backoff via `audit_events`, strict field/enum validation, stale `STARTED` attempt detector, and lease-protected reconciliation (`POST /api/v1/executions/{verify,reconcile,sweep-stale,reconcile-unknown}` under reviewer auth).

> **MVP Scope Note:** Week 4 uses an in-memory `MockExecutionAdapter` only and performs **no** automatic retries or `RecoveryDecision` writes (Week 5). Shared `REVIEWER_API_KEY` authentication is an MVP control; see [docs/week3-architecture.md](docs/week3-architecture.md) and [docs/week4-execution-architecture.md](docs/week4-execution-architecture.md).

## Local Setup (Windows PowerShell)

```powershell
# 1. Copy environment template (replace placeholder passwords for real use)
Copy-Item .env.example .env

# 2. Install Python 3.12 and sync dependencies using uv
uv python install 3.12
uv sync

# 3. Start PostgreSQL 16 and Redis 7 (requires Docker Desktop running)
docker compose up -d
docker compose ps

# 4. Run the FastAPI server
uv run uvicorn app.main:app --reload
```

Endpoints once running:
- Liveness: `http://127.0.0.1:8000/health`
- Readiness: `http://127.0.0.1:8000/ready`
- OpenAPI docs: `http://127.0.0.1:8000/docs`

## Administrator Provisioning CLI

AgentGuard exposes **no** public agent-registration endpoint. Provision agents and API keys using the local CLI:

```powershell
# Show available commands and options
uv run python -m app.cli --help

# Create an agent and issue its initial API key
# Valid environments: development, staging, production
uv run python -m app.cli create-agent --name research-agent --environment development

# Issue an additional key for an existing active agent
uv run python -m app.cli issue-key --agent-id <AGENT_UUID> --key-name rotation-key --expires-days 90

# Immediately revoke an existing API key
uv run python -m app.cli revoke-key --key-id <KEY_UUID>
```

> **One-time key warning:** Plaintext API keys are printed **once** immediately after database commit and are never persisted or recoverable. Copy and store the key securely right away.

Example authenticated call against the Gateway (replace `<YOUR_API_KEY>` with your locally provisioned key):

```powershell
$headers = @{
    "Authorization"   = "Bearer <YOUR_API_KEY>"
    "Idempotency-Key" = "example-idem-001"
}
Invoke-RestMethod -Uri http://127.0.0.1:8000/api/v1/agents/me -Headers $headers
```

## Quality Checks

```powershell
# Run linter
uv run ruff check .

# Check formatting
uv run ruff format --check .

# Run tests
uv run pytest

# Check Alembic config
uv run alembic current
```

## Roadmap

- **Week 1 (Completed):** Foundation, 11 core ORM models, Alembic migrations `0001`–`0003`, database hardening.
- **Week 2 (Completed):** Security foundation, Agent Integration Gateway REST API, security hardening, provisioning CLI.
- **Week 3 (Completed — committed `8f230b2`):** Action Safety Engine, Policy Evaluation Engine, Risk Assessment Engine, Evaluation Orchestrator, Human Approval Manager, live PostgreSQL concurrency & security verification.
- **Week 4 (Completed — pending commit):** Execution Controller, three-phase lifecycle, Outcome Verification, Stale-Attempt Detection, Reconciliation, live PostgreSQL E2E & concurrency verification.
- **Week 5 (Planned):** Failure diagnosis, `RecoveryDecision` engine, authorized retry/compensation.
- **Week 6 (Planned):** Python SDK / agent integrations, React + TypeScript dashboard, full integration & Docker deployment.
