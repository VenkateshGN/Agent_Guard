# AgentGuard — Week 8 End-to-End Demo Guide (Windows PowerShell)

A complete, reproducible walkthrough of **AgentGuard** as safety, execution-control, failure-diagnosis, and intelligent-recovery middleware for an external LangGraph AI agent.

> **Product Question:** *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

AgentGuard is **not** a chatbot, LLM, or agent framework replacement. External agents (such as LangGraph) propose actions; AgentGuard independently authenticates, evaluates policy and risk, requires human approval, executes inside isolated subprocesses, verifies outcomes, diagnoses ambiguity, and governs safe recovery.

> **Honest Reliability Guarantee:** AgentGuard **does not** claim universal "guaranteed exactly-once execution" across arbitrary external providers. Instead, it prevents accidental duplicate calls through:
> - Separate caller idempotency keys (`action_requests.idempotency_key`) and internal execution keys (`executions.idempotency_key`, `ag_exec_...`) passed to idempotency-capable providers.
> - Fail-closed `UNKNOWN` handling whenever timeouts, connection drops, or crashes obscure the outcome.
> - Conservative adapter capability gates (`StripeRefundTestAdapter` sets `supports_authoritative_absence = False`, `supports_retry_after_absent = False`, `supports_retry_after_failed = False`).
> - Mandatory reconciliation before retry, escalating safely to `ESCALATED` whenever a provider reference is missing and absence cannot be proven.

---

## 1. Prerequisites & Directory Structure

### Prerequisites (Windows)
- **Python 3.12** managed via **[uv](https://docs.astral.sh/uv/)**
- **Docker Desktop** (WSL 2 backend, Linux containers)
- **Node.js 20+** and **npm** (for the React + TypeScript dashboard)
- **Git**

### Key Demo Directories

```text
Agent_Guard/
├── app/                                 # FastAPI modular monolith + CLI + durable worker
│   ├── cli.py                           # Admin provisioning CLI (no public registration)
│   ├── modules/execution/               # 3-phase controller, isolation, Stripe adapter, verify, reconcile
│   ├── modules/diagnosis/               # Deterministic evidence-based failure diagnosis
│   ├── modules/recovery/                # RecoveryPolicyEvaluator & RecoveryDecisionService
│   ├── modules/dashboard/               # Read-only /api/v1/dashboard/* APIs
│   └── workers/main.py                  # Durable PostgreSQL SKIP LOCKED background worker
├── sdk/python/agentguard/               # Standalone Python SDK for external agents
├── integrations/langgraph/              # Reusable ProtectedTool & StateGraph primitives
├── examples/
│   ├── langgraph_refund_agent/          # Standalone external LangGraph refund agent (Step 8B)
│   └── local_stripe_provider/           # Deterministic loopback Stripe-compatible server (Step 8C)
├── frontend/                            # React + TypeScript + Vite administrative dashboard
├── tests/integration/
│   ├── test_langgraph_refund_agent_integration.py
│   └── test_week8_e2e_stripe_scenarios.py
└── docs/
    ├── week8-end-to-end-demo-architecture.md
    └── week8-end-to-end-demo-guide.md   # This guide
```

### Install Dependencies

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard

# Backend + optional locked integrations (includes LangGraph)
uv python install 3.12
uv sync --group integrations

# Standalone Python SDK (editable install)
uv pip install -e ./sdk/python

# React Dashboard
Set-Location frontend
npm ci
Set-Location ..
```

---

## 2. Environment Configuration (Safe Placeholders Only)

Never commit `.env`, never paste real credentials into docs or logs, and never pass live Stripe keys (`sk_live_` / `rk_live_`, which AgentGuard hard-rejects).

If setting up from scratch, copy `.env.example` to `.env` and populate strong local values:

```powershell
Copy-Item .env.example .env
# Generate 32+ character local secrets (do not commit):
# python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Key environment variable names used in the demo:

| Variable | Placeholder / Demo Value | Used By |
| --- | --- | --- |
| `DATABASE_URL` | `postgresql+psycopg://agentguard:<PASSWORD>@localhost:5433/agentguard` | API, Worker, CLI, Alembic |
| `REDIS_URL` | `redis://localhost:6379/0` | API rate limiting |
| `API_KEY_PEPPER` | `<32+_CHAR_RANDOM_SECRET>` | API, CLI (HMAC-SHA256 agent keys) |
| `REVIEWER_AUTH_MODE` | `legacy_shared_key` *(or `hybrid` / `oidc`)* | API |
| `REVIEWER_API_KEY` | `<32+_CHAR_RANDOM_SECRET>` | API, Dashboard login |
| `EXECUTION_ISOLATION_ENABLED` | `true` | API, Worker |
| `STRIPE_REFUND_ADAPTER_ENABLED` | `true` | API, Worker (via `build_adapter_registry`) |
| `STRIPE_TEST_API_KEY` | `sk_test_<SYNTHETIC_DEMO_KEY_NOT_REAL>` | API, Worker (injected only into Stripe subprocess) |
| `STRIPE_API_BASE_URL` | `http://127.0.0.1:9110` | API, Worker (local provider; `development`/`test` only) |
| `AGENTGUARD_BASE_URL` | `http://127.0.0.1:8000` | External LangGraph agent only |
| `AGENTGUARD_API_KEY` | `<PROVISIONED_AGENT_API_KEY>` | External LangGraph agent only |

> **Security Boundary:** The external LangGraph agent (`examples/langgraph_refund_agent/`) reads **only** `AGENTGUARD_BASE_URL`, `AGENTGUARD_API_KEY`, and bounded timeout/polling vars. It never receives `STRIPE_TEST_API_KEY`, `DATABASE_URL`, `API_KEY_PEPPER`, or `REVIEWER_API_KEY`.

---

## 3. Start Docker Desktop, PostgreSQL 16 & Redis 7

1. Open **Docker Desktop** on Windows and wait until the engine reports **Running**.
2. Verify Docker and start services:

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard

docker info --format "ServerVersion={{.ServerVersion}} Context={{.Name}}"
docker compose up -d
docker compose ps
```

Expected:
- `agentguard-postgres` (`postgres:16-alpine`) — `healthy`, port `0.0.0.0:5433->5432/tcp`
- `agentguard-redis` (`redis:7-alpine`) — `healthy`, port `0.0.0.0:6379->6379/tcp`

3. Verify migrations (expected Alembic head: `d7f2a9c4b1e8`):

```powershell
uv run alembic upgrade head
uv run alembic current
```

---

## 4. Start the Local Stripe-Compatible Provider (Terminal 1)

Loopback-only (`127.0.0.1:9110`), zero external network calls, deterministic refund IDs (`re_demo_000001`, …):

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard
uv run python -m examples.local_stripe_provider.server --port 9110 --mode succeed
```

Expected output:
```json
{"status": "listening", "base_url": "http://127.0.0.1:9110", "mode": "succeed", "hang_seconds": 5.0}
```

Inspect state at any time (contains zero auth headers or API keys):
```powershell
Invoke-RestMethod http://127.0.0.1:9110/_demo/state | ConvertTo-Json -Depth 5
```

---

## 5. Start the AgentGuard FastAPI Backend (Terminal 2)

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard

$env:STRIPE_REFUND_ADAPTER_ENABLED = "true"
$env:STRIPE_TEST_API_KEY = "sk_test_<SYNTHETIC_DEMO_KEY_NOT_REAL>"
$env:STRIPE_API_BASE_URL = "http://127.0.0.1:9110"
$env:EXECUTION_ISOLATION_ENABLED = "true"

uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Verify liveness and readiness:
```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/ready
```

Expected `/ready`: `{"status": "ready", "checks": {"database": "ok", "redis": "ok"}}`.

---

## 6. Start the Durable Background Worker (Terminal 3)

Must use the **same** Stripe adapter settings as the API so API and worker resolve identical adapters via `build_adapter_registry(get_settings())`:

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard

$env:STRIPE_REFUND_ADAPTER_ENABLED = "true"
$env:STRIPE_TEST_API_KEY = "sk_test_<SYNTHETIC_DEMO_KEY_NOT_REAL>"
$env:STRIPE_API_BASE_URL = "http://127.0.0.1:9110"
$env:EXECUTION_ISOLATION_ENABLED = "true"

uv run python -m app.workers.main
```

---

## 7. Start the React Administrative Dashboard (Terminal 4)

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard\frontend
npm run dev
```

Open `http://localhost:5173`. Sign in with your configured `REVIEWER_API_KEY` and any valid `X-Reviewer-ID` (e.g., `demo-reviewer`). Credentials stay strictly in memory for the current browser tab — never stored in `localStorage` or `sessionStorage`.

---

## 8. Provision a Demo Agent & Policy (Terminal 5)

AgentGuard exposes **no** public agent-registration or policy-write API.

```powershell
Set-Location C:\Users\venuv\Downloads\Agent_Guard

# 1. Create an ACTIVE development agent (API key is printed ONCE — copy it safely)
uv run python -m app.cli create-agent --name demo-refund-agent --environment development

# 2. Seed an ACTIVE REQUIRE_APPROVAL policy and AgentPermission for payment.refund
#    using AgentGuard's existing SQLAlchemy models (no raw SQL secrets in chat).
uv run python -c "
from sqlalchemy import select
from app.db.session import get_session_factory
from app.db.models import Agent, AgentPermission, Policy
from app.core.enums import PolicyEffect, PolicyStatus

with get_session_factory()() as s:
    agent = s.execute(select(Agent).where(Agent.name == 'demo-refund-agent')).scalar_one()
    policy = s.execute(select(Policy).where(Policy.name == 'demo-refund-approval')).scalar_one_or_none()
    if policy is None:
        policy = Policy(
            name='demo-refund-approval',
            version=1,
            action_type='payment.refund',
            effect=PolicyEffect.REQUIRE_APPROVAL.value,
            priority=10,
            status=PolicyStatus.ACTIVE.value,
            rules={'schema_version': 1},
        )
        s.add(policy)
        s.flush()
    perm = s.execute(
        select(AgentPermission).where(
            AgentPermission.agent_id == agent.id,
            AgentPermission.policy_id == policy.id,
        )
    ).scalar_one_or_none()
    if perm is None:
        s.add(AgentPermission(agent_id=agent.id, policy_id=policy.id, is_active=True, granted_by='demo-setup'))
    s.commit()
    print('Seeded policy:', policy.id, 'for agent:', agent.id)
"
```

Configure **only** agent-facing variables in the demo agent shell:

```powershell
$env:AGENTGUARD_BASE_URL = "http://127.0.0.1:8000"
$env:AGENTGUARD_API_KEY = "<PASTE_PROVISIONED_AGENT_API_KEY>"
```

---

## 9. Scenario A — Successful Sensitive Refund

1. Ensure the local provider is clean and in `succeed` mode:
```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:9110/_demo/reset
```

2. Run the external LangGraph refund agent (exits with `APPROVAL_REQUIRED`):
```powershell
uv run python -m examples.langgraph_refund_agent.agent `
  --order-id ORD-A-1001 `
  --amount 2500 `
  --currency USD `
  --payment-intent-id pi_demo_a_123456 `
  --idempotency-key refund-demo-a-001 `
  --no-wait
```

Record the printed `action_id` and `approval_id`.

3. Approve the pending refund using reviewer credentials:
```powershell
$revHeaders = @{
    "X-Reviewer-Key" = "<YOUR_REVIEWER_API_KEY>"
    "X-Reviewer-ID"  = "demo-reviewer"
}
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/v1/approvals/<APPROVAL_ID>/approve" `
  -Headers $revHeaders `
  -ContentType "application/json" `
  -Body '{"comment":"Approved Scenario A refund."}'
```

4. Resume the LangGraph agent with the **same** `action_id` and `idempotency_key`:
```powershell
uv run python -m examples.langgraph_refund_agent.agent `
  --order-id ORD-A-1001 `
  --amount 2500 `
  --currency USD `
  --payment-intent-id pi_demo_a_123456 `
  --idempotency-key refund-demo-a-001 `
  --resume-action-id <ACTION_ID>
```

Expected: `outcome = "EXECUTED"`, `execution_status = "SUCCEEDED"`, `external_reference = "re_demo_000001"`.

5. Trigger independent outcome verification:
```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/v1/executions/<EXECUTION_ID>/verify" `
  -Headers $revHeaders
```

Expected:
- `outcome = "VERIFIED"`, `verified_at` populated.
- Provider `/_demo/state`: `side_effect_count = 1`, `post_request_count = 1`, `lookup_count = 1`, `refund_ids = ["re_demo_000001"]`.
- Audit trail contains: `action.received`, `approval.requested`, `approval.approved`, `execution.started`, `execution.succeeded`, `execution.verification_attempted`, `execution.verified`.

---

## 10. Scenario B1 — Known-Reference Ambiguous Outcome (Reconciled & Verified)

Demonstrates when a provider creates a refund and AgentGuard persists the `re_...` reference, yet the execution attempt ends `TIMEOUT` (`Execution.status = UNKNOWN`):

- Covered deterministically by automated E2E test:
```powershell
uv run pytest tests/integration/test_week8_e2e_stripe_scenarios.py -k scenario_b1 -v
```

Expected results (verified 2× for determinism):
- `ExecutionAttempt #1`: stays immutable `TIMEOUT` (`HardExecutionTimeout`).
- Diagnosis: `NETWORK_TIMEOUT` / `HIGH` / `POTENTIALLY_EXECUTED` (`may_have_executed = true`).
- Recovery decision: `RECONCILE` (never `RETRY`).
- Background worker processes `UNKNOWN_EXECUTION_RECONCILIATION` via `GET /v1/refunds/re_demo_000001` → `Execution.SUCCEEDED` (`verified_at = NULL`), `ActionRequest.COMPLETED`.
- Independent `verify()` confirms downstream state → `VERIFIED` (`verified_at` populated).
- Provider `/_demo/state`: `side_effect_count = 1`, `post_request_count = 1`, `lookup_count = 2` (`1` reconcile + `1` verify), `0` blind retries.

---

## 11. Scenario B2 — Unknown-Reference Hard Subprocess Timeout (Safe Uncertainty & Escalation)

Demonstrates AgentGuard's core safety guarantee when the provider creates the refund and **hangs before returning a refund ID**:

1. Reset provider and switch to `hang_after_create` (with `hang_seconds = 8.0`):
```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:9110/_demo/reset
Invoke-RestMethod -Method Post http://127.0.0.1:9110/_demo/mode `
  -ContentType "application/json" `
  -Body '{"mode":"hang_after_create","hang_seconds":8.0}'
```

2. Run the API and Worker with a short trusted timeout override for `stripe-refund-test` (e.g., `EXECUTION_ADAPTER_TIMEOUT_OVERRIDES='{"stripe-refund-test": 3.0}'` and `RECONCILIATION_MAX_ATTEMPTS=2`), then submit, approve, and resume with `--request-recovery-decision`.

Or run the automated live PostgreSQL + subprocess isolation test (2× determinism):
```powershell
uv run pytest tests/integration/test_week8_e2e_stripe_scenarios.py -k scenario_b2 -v
```

Expected results:
- Provider creates **exactly 1 refund** (`side_effect_count = 1`, `post_request_count = 1`) and hangs.
- Parent `SubprocessExecutionRunner` terminates the child process at the hard deadline (`HardExecutionTimeout`).
- `Execution.status = UNKNOWN`, `external_reference = null`, `ExecutionAttempt #1 = TIMEOUT`.
- Diagnosis: `NETWORK_TIMEOUT` / `HIGH` / `POTENTIALLY_EXECUTED` (`may_have_executed = true`).
- Recovery decision: `RECONCILE` (never `RETRY`).
- Because `external_reference` is missing and `StripeRefundTestAdapter` has `supports_authoritative_absence = False`, reconciliation **never fabricates a refund ID or guesses absence**:
  - Attempt #1 → `INDETERMINATE` → stays `UNKNOWN`.
  - Attempt #2 (after backoff) → `ESCALATED` (`ActionRequest.ESCALATED`, `verified_at = NULL`).
- Provider `lookup_count = 0`, `0` blind retries, `0` duplicate refunds.

---

## 12. Dashboard Walkthrough (`http://localhost:5173`)

1. **Overview (`/`):** Distinguishes `Successful Executions`, `Failed Executions (Confirmed failure)`, `Unknown Executions (Ambiguous — NOT failed)`, `Pending Recovery`, and `Escalated Actions`.
2. **Actions (`/actions`):** Paginated action list; drawer shows agent, policy decision/version, risk score/level, approval state, and chronological action-level timeline (notes raw payloads & idempotency keys are omitted by API security policy).
3. **Approvals (`/approvals`):** Read-only monitoring queue (approvals execute only via authorized reviewer backend endpoints).
4. **Executions (`/executions`):** Lists logical executions (never double-counting attempts) with `OutcomeSemanticsLegend` explaining all 8 states (`SUCCEEDED`, `VERIFIED`, `FAILED`, `TIMEOUT`, `UNKNOWN`, `DISCREPANCY`, `INDETERMINATE`, `ESCALATED`).
5. **Execution Details (`/executions/:id`):**
   - Explicit amber `UNKNOWN` banner (*never* shown as `FAILED`) or purple `ESCALATED` banner.
   - **Action Governance Context** (agent, policy, risk, approval).
   - **Failure Diagnosis** (category, severity, certainty, `may_have_executed`, redacted evidence).
   - Separated **Execution Attempts** (immutable provider calls) vs **Reconciliation Attempts** (read-only lookup checks).
   - **Recovery Decisions** (redacted reason, status, strategy).
   - **Unified Chronological Lifecycle Timeline** merging pre-execution `ACTION` events (`execution_id = NULL`) and `EXECUTION` events sorted oldest → newest.
6. **Recovery (`/recovery`):** Filterable read-only Recovery Center showing all 6 strategies (`RETRY`, `RECONCILE`, `COMPENSATE`, `WAIT`, `ESCALATE`, `NO_ACTION`).
7. **Audit Logs (`/audit-logs`):** `ACTION` vs `EXECUTION` scope badges, expandable redacted metadata, and `ASC`/`DESC` chronological sort toggle.

---

## 13. Full Verification Suite & Safe Cleanup

### Automated Verification Commands

```powershell
# Backend lint, formatting & complete suite (requires healthy PG16 + Redis7)
uv run ruff check .
uv run ruff format --check .
uv run alembic current
uv run pytest -q -rs

# Frontend checks
Set-Location frontend
npm run typecheck
npm run lint
npm run test
npm run build
Set-Location ..
```

### Verify Zero Leftover Test Rows & Clean Up Demo Data

```powershell
uv run python -c "
from sqlalchemy import text
from app.db.session import get_engine
tables = [
    'agents','agent_api_keys','agent_permissions','policies',
    'action_requests','risk_assessments','approvals','executions',
    'execution_attempts','recovery_decisions','audit_events','background_jobs'
]
with get_engine().connect() as c:
    for t in tables:
        print(f'{t}={c.execute(text(f\"SELECT count(*) FROM {t}\")).scalar_one()}')
"
```

To reset only the local Stripe-compatible test provider:
```powershell
Invoke-RestMethod -Method Post http://127.0.0.1:9110/_demo/reset
```

To remove the demo agent/policy created manually in Section 8, delete them via SQL or stop Docker services cleanly (**never** run `docker compose down -v` unless you intentionally want to wipe local volumes):
```powershell
docker compose stop
```

---

## 14. Troubleshooting (Windows PowerShell)

| Symptom | Cause | Resolution |
| --- | --- | --- |
| `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified` | Docker Desktop is stopped | Open Docker Desktop interactively and wait until status is **Running**; confirm with `docker info`. |
| `Connection refused` on `127.0.0.1:5433` | PostgreSQL container is stopped | Run `docker compose up -d` and wait until `agentguard-postgres` shows `(healthy)`. |
| `redis` check shows `unavailable` in `/ready` | Redis container is stopped | Run `docker compose up -d`; rate limiting fails closed on sensitive routes when Redis is unavailable. |
| Port `8000`, `5173`, or `9110` already in use | Existing dev process running | Find PID with `Get-NetTCPConnection -LocalPort <PORT> \| Select-Object OwningProcess` and stop cleanly. |
| `503 REVIEWER_AUTH_NOT_CONFIGURED` | `REVIEWER_API_KEY` not configured (or `< 32` chars) | Configure a 32+ char `REVIEWER_API_KEY` in `.env` (or switch to `REVIEWER_AUTH_MODE=oidc`). |
| `401 INVALID_API_KEY` | Wrong or revoked agent key | Re-check `AGENTGUARD_API_KEY` or issue a new key via `uv run python -m app.cli issue-key`. |
| Scenario B2 times out with `side_effect_count=0` | Subprocess timeout shorter than Windows Python import time | Use `stripe-refund-test` override `>= 3.0` seconds with `hang_seconds >= 8.0`. |
| `429 RATE_LIMITED` during repeated demo runs | Redis distributed rate limit triggered | Wait `Retry-After` seconds or adjust dev limits in `.env`. |

---

## 15. Known Limitations & Optional Manual Stripe Test Mode

- **Missing refund ID after timeout:** `StripeRefundTestAdapter` cannot look up refunds by `Idempotency-Key` via Stripe's REST API, so a pre-response hard timeout remains `UNKNOWN` and escalates rather than falsely retrying or reporting failure.
- **No public admin write APIs:** Demo policies and permissions are seeded via SQLAlchemy/CLI rather than HTTP endpoints by design.
- **Shared-key MVP reviewer auth:** `REVIEWER_AUTH_MODE=legacy_shared_key` is suitable for local demos only; staging/production should use `REVIEWER_AUTH_MODE=oidc` with RS256/ES256 JWT validation and RBAC.
- **Optional real Stripe Test Mode:** Developers with their own Stripe Test Mode key (`sk_test_...`) may manually point `STRIPE_API_BASE_URL=https://api.stripe.com` and run the opt-in test (`AGENTGUARD_RUN_LIVE_STRIPE_TESTS=1`). Never use live keys (`sk_live_` / `rk_live_`).
- **No Kubernetes / message broker required:** The demo runs entirely on the modular monolith + PostgreSQL 16 + Redis 7 + Vite dev server.
