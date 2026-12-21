# AgentGuard

**AI Agent Safety, Execution Monitoring and Intelligent Recovery Middleware**

> *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

AgentGuard evaluates AI agent actions before execution, verifies actual outcomes after execution, diagnoses failures, and determines safe recovery strategies.

## Current Milestone: Week 1 — Step 1A (Repository & Runtime Foundation)

Included in Step 1A:
- Modular monolith repository layout with `app/core/` and `app/db/`.
- Python `3.12` environment managed by `uv`.
- Pydantic Settings configuration (`.env.example` committed, `.env` gitignored).
- Structured logging (`development` readable / `staging` & `production` JSON).
- Synchronous SQLAlchemy 2.0 base, naming conventions, UUID/UTC mixins, and session management using `psycopg[binary]`.
- `app/db/models/__init__.py` as the Alembic model re-export entry point (ORM models start in Step 1B).
- Alembic wired to `app.core.config.get_settings().database_url`.
- Docker Compose configuration for PostgreSQL 16 and Redis 7 with health checks.
- FastAPI app with `/health` (liveness, DB-independent) and `/ready` (readiness, `SELECT 1`).
- Initial unit tests (`pytest`) and lint/format config (`ruff`).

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

- **Week 1:** Foundation (Step 1A), Identity & Policy ORM models (Step 1B), Action/Execution/Recovery/Audit ORM models (Step 1C)
- **Week 2:** Agent Integration Gateway, REST API, authentication, Python SDK
- **Week 3:** Action validation, security, policies, permissions, risk assessment
- **Week 4:** Execution controller, state management, outcome verification, idempotency
- **Week 5:** Failure diagnosis, reconciliation, intelligent recovery
- **Week 6:** React + TypeScript dashboard, full integration, testing, Docker deployment
