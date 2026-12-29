# AgentGuard Public-Release Integration Examples

Runnable, safe-by-default examples built strictly against the real `agentguard-sdk` and `integrations/langgraph` APIs. None of these examples use live payment credentials or perform real financial transactions.

## Setup (Windows PowerShell)

```powershell
# From repository root after starting PostgreSQL, Redis, migrations, and API:
uv sync --locked --group integrations
uv pip install --no-deps -e ./sdk/python

$env:AGENTGUARD_BASE_URL = "http://127.0.0.1:8000"
$env:AGENTGUARD_API_KEY = "<PROVISIONED_AGENT_API_KEY>"
```

Provision an agent key via CLI (`uv run --no-sync python -m app.cli create-agent --name example-agent --environment development`). Ensure an active `Policy` and `AgentPermission` exist for your test `action_type` (policies are default-deny).

## Adapter & Payload Compatibility

Registered default action types: `inventory.read`, `payment.refund`, and `payment.payout` (see `app/modules/safety/registry.py` and `app/modules/execution/adapters/`).

- **`MockExecutionAdapter` (`development`/`test` default):** Accepts `payment.refund` with `{"order_id": "...", "amount": 2500}` inside `requested_payload` (optional extra fields are ignored).
- **`StripeRefundTestAdapter` (when `STRIPE_REFUND_ADAPTER_ENABLED=true`, Test Mode only):** Rejects unknown fields (`extra="forbid"`) and requires positive integer `amount` plus **exactly one** synthetic target (`payment_intent_id` matching `pi_...` or `charge_id` matching `ch_...`), alongside optional `currency`, `reason`, and `order_id`. Examples `02`, `04`, and `05` include synthetic `pi_example_001` so they satisfy both schemas.

## Examples

| File | What It Demonstrates |
|---|---|
| [01_basic_sdk_lifecycle.py](01_basic_sdk_lifecycle.py) | `inventory.read` lifecycle via `AgentGuardClient.from_env()`: `agents.me()`, `actions.submit()`, `actions.evaluate()`, conditional `actions.execute()`, `actions.list_execution_attempts()`. |
| [02_idempotency_and_approval.py](02_idempotency_and_approval.py) | `payment.refund` caller-owned `idempotency_key` replay, `AgentGuardIdempotencyConflictError` (`409`) handling, and `AWAITING_APPROVAL` inspection via `actions.get_approval()`. |
| [03_unknown_diagnosis_and_recovery.py](03_unknown_diagnosis_and_recovery.py) | **Client-side handling contract** for `AgentGuardTimeoutError`, `UNKNOWN` outcomes, `executions.get_diagnosis()`, and `recovery.create_decision()` / `list_decisions()` without blind retry. *(Note: default `MockExecutionAdapter` returns `SUCCEEDED`, so it does not automatically trigger `UNKNOWN`; to reproduce a deterministic live timeout and reconciliation, see [`../local_stripe_provider/`](../local_stripe_provider/) and run `uv run --no-sync pytest tests/integration/test_week8_e2e_stripe_scenarios.py -v`.)* |
| [04_custom_tool_agent.py](04_custom_tool_agent.py) | Minimal custom tool-using agent wrapper that delegates `payment.refund` execution exclusively to AgentGuard (never runs local side effects). |
| [05_langgraph_protected_tool.py](05_langgraph_protected_tool.py) | Real `build_agentguard_graph(client=...)` integration from `integrations.langgraph` (includes repo-root `sys.path` bootstrap so direct script execution works from repo root). |

Run any script from the repository root (Windows PowerShell):

```powershell
uv run --no-sync python examples/public-release/01_basic_sdk_lifecycle.py
uv run --no-sync python examples/public-release/05_langgraph_protected_tool.py
```
