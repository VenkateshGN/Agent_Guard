# External LangGraph Refund Agent (`examples/langgraph_refund_agent/`)

A standalone external AI-agent example demonstrating how a LangGraph workflow submits sensitive `payment.refund` actions exclusively through **AgentGuard** via the Python SDK (`sdk/python/agentguard/`) and shared LangGraph integration (`integrations/langgraph/`).

## Security Boundaries

- Holds **only** `AGENTGUARD_BASE_URL` and `AGENTGUARD_API_KEY`.
- Contains **zero** Stripe SDK imports, **zero** database imports, **zero** reviewer credentials, and **zero** local refund execution callables.
- Never bypasses human approval (`AWAITING_APPROVAL` polls within strict bounds and exits cleanly if approval has not arrived).
- Never regenerates caller `Idempotency-Key` when resuming an existing `action_id` or handling an `UNKNOWN` outcome.
- Never blindly retries `UNKNOWN` executions; instead performs read-only inspection of `/diagnosis` and `/recovery-decisions`.

> **Step 8B Scope Note:** End-to-end Stripe adapter wiring (API/worker registry alignment) and the deterministic local Stripe-compatible HTTP provider belong to **Step 8C**. In Step 8B, tests exercise the real AgentGuard REST APIs with the existing mock/fault-injection adapters.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `AGENTGUARD_BASE_URL` | No | `http://127.0.0.1:8000` | AgentGuard API base URL |
| `AGENTGUARD_API_KEY` | Yes | — | Provisioned agent API key from `python -m app.cli create-agent` |
| `AGENTGUARD_TIMEOUT_SECONDS` | No | `15.0` | Bounded HTTP client timeout (0.5–120.0) |
| `REFUND_AGENT_POLL_INTERVAL_SECONDS` | No | `2.0` | Seconds between approval-status polls (0.0–60.0) |
| `REFUND_AGENT_MAX_POLL_ATTEMPTS` | No | `30` | Maximum approval-status polls (1–300) |

## Usage (Windows PowerShell)

```powershell
# 1. Provision a development agent (one-time; copy the printed API key securely)
uv run python -m app.cli create-agent --name demo-refund-agent --environment development

# 2. Grant payment.refund permission & active REQUIRE_APPROVAL policy in development DB
#    (No public write endpoint exists — see docs/week8-end-to-end-demo-guide.md in Step 8E.)

# 3. Run the external LangGraph refund agent
$env:AGENTGUARD_BASE_URL = "http://127.0.0.1:8000"
$env:AGENTGUARD_API_KEY = "<paste-provisioned-agent-api-key>"

uv run python -m examples.langgraph_refund_agent.agent `
  --order-id ORD-1001 `
  --amount 2500 `
  --currency USD `
  --payment-intent-id pi_demo_123456 `
  --idempotency-key refund-ord-1001-001

# 4. Resume an existing action_id without re-submitting (preserves identity & idempotency)
uv run python -m examples.langgraph_refund_agent.agent `
  --order-id ORD-1001 `
  --amount 2500 `
  --currency USD `
  --payment-intent-id pi_demo_123456 `
  --idempotency-key refund-ord-1001-001 `
  --resume-action-id <ACTION_UUID>
```
