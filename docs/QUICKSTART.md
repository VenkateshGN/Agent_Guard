# AgentGuard Quick Start

Run AgentGuard locally, provision an agent, submit an action through the Python SDK, verify the platform health, and run the test suites.

> **Readiness note:** AgentGuard is currently **`RC1-READY` (not `PRODUCTION-READY`)**. Use synthetic/test data only. `StripeRefundTestAdapter` rejects live keys (`sk_live_`/`rk_live_`) and is blocked when `APP_ENV=production`.

## 1. Overview & Architecture Summary

AgentGuard answers: *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

- **External AI agents** (e.g., Python scripts, LangGraph) propose actions via the REST API or `agentguard-sdk`.
- **FastAPI API (`app/main.py`)** authenticates agents (peppered HMAC API keys), enforces Redis 7 rate limits, runs deterministic Safety → Policy → Risk evaluation, queues human approvals, and runs the 3-phase Execution Controller (releasing DB locks before isolated external execution).
- **PostgreSQL 16** stores all identity, policy, action, approval, execution, recovery, audit, and durable `background_jobs` records (`12` ORM tables).
- **Redis 7** handles distributed rate limiting only (never durable execution state).
- **Background worker (`app/workers/main.py`)** processes stale scans, reconciliation, approval expiration, and lease maintenance via `SKIP LOCKED` + `claim_generation` fencing.
- **React dashboard (`frontend/`)** provides read-only visibility across Overview, Actions, Approvals, Executions, Recovery Center, and Audit Logs.

## 2. Prerequisites

- **Python `3.12+`** managed via [`uv`](https://docs.astral.sh/uv/) (`.python-version` pins `3.12`)
- **Docker Desktop** (PostgreSQL 16 and Redis 7)
- **Node.js `20+`** and `npm` (for the React dashboard)
- **Git**

## 3. Repository Setup & Environment Configuration

```powershell
git clone https://github.com/VenkateshGN/Agent_Guard.git
cd Agent_Guard

# Copy template config (never commit .env)
Copy-Item .env.example .env

# Generate strong 32+ char local secrets (replace placeholders in .env)
uv run python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Key values in `.env`:
- `DATABASE_URL` — must match `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT` (`5433` default).
- `API_KEY_PEPPER` — required, `>= 32` characters (HMAC pepper for agent API keys).
- `REDIS_URL` — default `redis://localhost:6379/0` (`REDIS_PASSWORD` may stay unset for passwordless local dev).
- `REVIEWER_AUTH_MODE` — `legacy_shared_key` (default for local dashboard), `hybrid`, or `oidc` (`oidc` required in `production`).
- `REVIEWER_API_KEY` — uncomment and set (`>= 32` chars) to sign into the local React dashboard.

Install locked backend dependencies and the optional editable Python SDK:

```powershell
uv python install 3.12
uv sync --locked --group integrations
uv pip install --no-deps -e ./sdk/python
uv run --no-sync python -c "import agentguard; print('SDK version:', agentguard.__version__)"
```

## 4. Start PostgreSQL 16 & Redis 7 and Run Migrations

```powershell
docker compose up -d
docker compose ps   # postgres on localhost:5433, redis on localhost:6379

uv run --no-sync alembic upgrade head
uv run --no-sync alembic current   # expected: d7f2a9c4b1e8 (head)
```

*(Optional)* Start the durable background worker in a second terminal or via Compose profile:

```powershell
uv run --no-sync python -m app.workers.main
# or: docker compose --profile worker up -d --build
```

## 5. Start the API & Verify Health Checks

```powershell
uv run --no-sync uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify liveness and readiness (separate PowerShell window):

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/ready
```

Expected: `/health` returns `status: "ok"`; `/ready` returns `status: "ready"` with `database: "ok"` and `redis: "ok"`.

*(Optional)* Start the React dashboard:

```powershell
Set-Location frontend
npm ci
npm run dev   # http://localhost:5173 (proxies /api, /health, /ready to 127.0.0.1:8000)
```

Sign in with any non-empty reviewer ID and your local `REVIEWER_API_KEY` (stored in browser tab memory only).

## 6. Provision an Agent & API Key (CLI Only)

There is no public agent self-registration endpoint:

```powershell
uv run --no-sync python -m app.cli create-agent `
  --name quickstart-agent `
  --environment development `
  --key-name dev-key `
  --expires-days 90
```

Save the printed `API Key` immediately — AgentGuard stores only its peppered HMAC hash and cannot display it again. Additional key commands:

```powershell
uv run --no-sync python -m app.cli issue-key --agent-id <AGENT_UUID> --key-name rotation-key --expires-days 90
uv run --no-sync python -m app.cli revoke-key --key-id <KEY_UUID>
```

## 7. Minimal End-to-End Python SDK Example

Set the agent environment variables in the caller shell (agents hold **no** DB, Redis, or provider secrets):

```powershell
$env:AGENTGUARD_BASE_URL = "http://127.0.0.1:8000"
$env:AGENTGUARD_API_KEY = "<YOUR_PROVISIONED_AGENT_API_KEY>"
```

```python
from agentguard import AgentGuardClient

with AgentGuardClient.from_env() as client:
    me = client.agents.me()
    print(f"Authenticated as {me.name} ({me.environment})")

    action = client.actions.submit(
        action_type="payment.refund",
        name="Quickstart refund",
        idempotency_key="quickstart-refund-001",
        requested_payload={
            "order_id": "ord_qs_001",
            "amount": 2500,
            "currency": "USD",
            # Synthetic illustrative target required when StripeRefundTestAdapter is enabled;
            # MockExecutionAdapter requires only {order_id, amount} in requested_payload.
            "payment_intent_id": "pi_example_001",
        },
        context={"source": "quickstart"},
    )
    evaluation = client.actions.evaluate(action.id)
    print(f"Action {action.id}: status={evaluation.status}")
```

Note: policies are **default-deny**. To authorize an action type in your local DB, create an active `Policy` and `AgentPermission` (see [examples/public-release/README.md](../examples/public-release/README.md) and [docs/week8-end-to-end-demo-guide.md](week8-end-to-end-demo-guide.md)).

## 8. Run Backend & Frontend Tests

```powershell
# Backend (requires healthy PostgreSQL 16 and Redis 7)
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync pytest -q -rs

# Frontend
Set-Location frontend
npm run typecheck
npm run lint
npm run test -- --run
npm run build
Set-Location ..
```

The single expected skip in `pytest` is the opt-in live Stripe Test Mode test (`AGENTGUARD_RUN_LIVE_STRIPE_TESTS=1`).

## 9. Troubleshooting

| Symptom | Cause / Fix |
|---|---|
| `uv run` uses Python 3.10 instead of 3.12 | Run `uv python install 3.12` then `uv sync --locked --group integrations`. |
| `401` on `/api/v1/actions` | Missing/invalid `Authorization: Bearer <API_KEY>` or mismatched `API_KEY_PEPPER` between CLI and API. |
| `DENY` on `evaluate()` | Default-deny policy: verify an active `Policy` and `AgentPermission` exist for the agent and `action_type`. |
| `503` on financial/approval writes | Redis is unreachable; financial/approval/retry scopes fail closed by design. Check `docker compose ps` and `/ready`. |
| `alembic` fails to connect | Ensure `docker compose up -d` is healthy and `DATABASE_URL` port matches `POSTGRES_PORT` (`5433`). |
| Dashboard login fails (`401`/`503`) | Uncomment `REVIEWER_API_KEY` (`>= 32` chars) in `.env` and restart `uvicorn`. |

For the 5-service TLS Compose deployment, see [docs/production-deployment-guide.md](production-deployment-guide.md).
