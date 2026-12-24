# AgentGuard — Week 6 Step 6B: LangGraph Integration

> Documents the **implemented** LangGraph integration (`integrations/langgraph/`), order-management demo adapter (`integrations/langgraph/examples/order_management_demo.py`), and external example (`examples/langgraph_agent/demo_agent.py`). React dashboard work has **not** started.

## 1. Architecture

```text
Existing LangGraph Agent (orchestration & reasoning)
  └─► build_agentguard_graph(client) / ProtectedTool (integrations/langgraph/)
        └─► AgentGuardClient (sdk/python/agentguard/)
              └─► AgentGuard REST API (/api/v1/*)
                    └─► Safety -> Policy -> Risk -> Approval (if required)
                          └─► Execution Controller (server-registered ExecutionAdapter)
                                └─► Diagnosis / Reconciliation
```

`AgentGuardClient` is closed over by graph nodes and **never** placed in `AgentGuardGraphState`. `assert_no_secrets_in_state()` actively rejects secret keys (`api_key`, `reviewer_key`, `authorization`, `password`, `secret`, `api_key_pepper`).

---

## 2. Critical Execution Boundary (Zero Bypass)

- `ProtectedTool` **never accepts or executes a local business-logic callable**.
- Execution happens exclusively via AgentGuard's `POST /api/v1/actions/{action_id}/execute` (`client.actions.execute(action_id)`), which runs only adapters registered server-side in `AdapterRegistry`.
- **Architectural gap documented explicitly:** External LangGraph processes cannot dynamically register Python callbacks into AgentGuard's in-process `AdapterRegistry` over REST. The smallest safe integration contract is server-side adapter registration (or a future authenticated HTTP adapter protocol) — never client-side fallback execution. If an action type has no server-side adapter, AgentGuard fails closed with `422 UNSUPPORTED_ACTION_TYPE` and the wrapper returns `outcome=BLOCKED`.

---

## 3. Dependencies

- `langgraph>=0.6,<0.7` (installed in the environment as `langgraph==0.6.11`, declared separately in [`integrations/langgraph/pyproject.toml`](../integrations/langgraph/pyproject.toml) so core backend `pyproject.toml` dependencies remain untouched).
- `agentguard-sdk>=0.1.0,<0.2.0`.
- Zero LLM API keys, vector databases, or external services required.

---

## 4. State Transitions & Outcomes

Workflow nodes:
1. `receive_request` → validates no secrets in state.
2. `prepare_action` → optional deterministic planner hook.
3. `submit_and_evaluate` → `actions.submit()` then `actions.evaluate()` (or `get_evaluation()` on replay).
4. Conditional branch:
   - `APPROVED` → `execute_authorized` (`client.actions.execute(action_id)`).
   - `AWAITING_APPROVAL` → `await_approval` (`outcome=APPROVAL_REQUIRED`, **never** executes or fakes approval).
   - `REJECTED` / `ESCALATED` / error → `blocked` (**never** executes).
5. `finalize_result` → `END`.

Closed outcomes (`ProtectedToolOutcome`): `EXECUTED`, `APPROVAL_REQUIRED`, `DENIED`, `BLOCKED`, `FAILED`, `UNKNOWN`, `ERROR`.

On `UNKNOWN` or transport timeout/connection drop: the wrapper **never** retries or re-executes; it preserves `action_id` and `idempotency_key` for inspection, diagnosis, and reconciliation.

---

## 5. Known Limitations

- Server-side `DEFAULT_ADAPTER_REGISTRY` currently includes `MockExecutionAdapter` for `inventory.read`, `payment.refund`, and `payment.payout`; custom action types (e.g., `inventory.check`, `order.create`, `order.cancel`) require registering an adapter server-side (demonstrated by `MockOrderManagementAdapter`).
- Human approvals require an external reviewer using `X-Reviewer-Key` + `X-Reviewer-ID`; the LangGraph agent cannot approve its own actions.
- React dashboard and n8n integration are deferred to later steps.
