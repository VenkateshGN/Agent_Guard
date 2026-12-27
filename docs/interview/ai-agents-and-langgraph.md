# AgentGuard — AI Agents, LangGraph & Middleware Interview Guide

Source-verified interview reference covering **AI agents, tool calling, LangGraph integration, `ProtectedTool`, and AgentGuard's middleware boundary** (`week9-security-hardening`, commit `2a53953`). Every file path, class, method, and state below was verified directly against `integrations/langgraph/`, `sdk/python/agentguard/`, and `examples/langgraph_refund_agent/`.

---

## 1. AI Agents, LLMs & Tool Calling

- **LLM vs. Workflow vs. Agent:**
  - **LLM:** Stateless next-token predictor that takes text/messages and returns text or structured tool-call proposals. It has zero enforcement guarantees or direct side-effect authority.
  - **Workflow:** Deterministic directed graph where code defines exact transitions (e.g., `build_agentguard_graph()` in `integrations/langgraph/agentguard_node.py`).
  - **Agent:** A loop where an LLM proposes *which* tool/action to invoke based on context and observes results.
- **Why tool calling is a security boundary:** An LLM emitting `{"tool": "refund", "amount": 50000}` is **untrusted intent**—just like untrusted HTTP input. Prompt injection, hallucinated IDs, or retry loops must never translate directly into API calls carrying live provider credentials.

---

## 2. Why AgentGuard Is Middleware (Not an Orchestrator)

- AgentGuard does **not** run LLMs, manage prompt templates, choose tool order, or replace LangGraph, n8n, or custom Python agents.
- **Middleware separation:** Existing agents decide *what* action to propose; AgentGuard independently decides *whether* it is safe to run, executes it behind isolated subprocess timeouts, verifies downstream state, diagnoses failures, and governs recovery.
- **Safety decisions vs. LLM decisions:**
  - LLM output may populate candidate `requested_payload` or human-readable context.
  - **Zero** LLM calls exist anywhere in `SafetyEngine`, `PolicyEvaluator`, `assess_risk()`, `ApprovalService`, `ExecutionService`, `OutcomeVerificationService`, `FailureClassifier`, or `RecoveryPolicyEvaluator`.

---

## 3. LangGraph Integration Architecture (`integrations/langgraph/`)

| File | Symbol | Role |
| --- | --- | --- |
| `integrations/langgraph/protected_tool.py` | `ProtectedTool` | Wraps AgentGuard REST calls (`submit_and_evaluate`, etc.). **Never** accepts or invokes local Python business callables. |
| `integrations/langgraph/agentguard_node.py` | `build_agentguard_graph()` | Compiles a deterministic `StateGraph` (`receive_request -> prepare_action -> submit_and_evaluate -> [execute_authorized | await_approval | blocked]`). Closes over `AgentGuardClient`—never puts `client` in state. |
| `integrations/langgraph/state.py` | `AgentGuardGraphState`, `FORBIDDEN_STATE_KEYS`, `assert_no_secrets_in_state()` | Typed graph state rejecting `api_key`, `reviewer_key`, `reviewer_api_key`, `authorization`, `password`, `secret`, `api_key_pepper`. |
| `integrations/langgraph/schemas.py` | `ProtectedToolOutcome`, `ProtectedToolResult` | Frozen Pydantic v2 result union: `EXECUTED`, `APPROVAL_REQUIRED`, `DENIED`, `BLOCKED`, `FAILED`, `UNKNOWN`, `ERROR`. |
| `integrations/langgraph/exceptions.py` | `ProtectedExecutionBypassError` | Raised when credentials enter state or invariants are violated. |

**Why `ProtectedTool` cannot bypass AgentGuard in this integration:**
1. `ProtectedTool.__init__` accepts `adapter_ref: str | None` as *metadata only*—there is no callable parameter for direct Stripe/DB execution.
2. All execution routes exclusively through `AgentGuardClient.actions.execute()` → `POST /api/v1/actions/{id}/execute`.
3. Unregistered server-side `action_type` values fail closed with `422 UNSUPPORTED_ACTION_TYPE` instead of falling back to local execution.
4. `AgentGuardClient` lives in node closures, never in checkpointable `StateGraph` state.

---

## 4. Real Refund Agent Walkthrough (`examples/langgraph_refund_agent/`)

- **Configuration (`config.py`):** `RefundAgentConfig.from_env()` reads **only** agent-facing variables (`AGENTGUARD_BASE_URL`, `AGENTGUARD_API_KEY`, `AGENTGUARD_TIMEOUT_SECONDS`, `REFUND_AGENT_POLL_INTERVAL_SECONDS`, `REFUND_AGENT_MAX_POLL_ATTEMPTS`). It never reads `DATABASE_URL`, `STRIPE_TEST_API_KEY`, `REVIEWER_API_KEY`, or `API_KEY_PEPPER`. `redact_sensitive_text()` scrubs keys from console summaries.
- **Validated refund request (`refund_tool.py`):** `RefundRequest` (`extra="forbid", frozen=True`) requires positive integer `amount` (minor units; rejects `bool`/`float`), 3-letter ISO currency (normalized uppercase), valid `order_id`, and **exactly one** of `payment_intent_id` (`pi_...`) or `charge_id` (`ch_...`).
- **Protected graph runner (`agent.py`):**
  - `RefundAgentRunner` encapsulates the compiled `StateGraph` behind a validated public entry point.
  - `assert_clean_refund_state()` recursively inspects nested dicts/lists (bounded depth `6`) against `FORBIDDEN_STATE_KEYS | FORBIDDEN_AGENT_STATE_KEYS` (also blocking `stripe_api_key`, `stripe_test_api_key`, `database_url`, `postgres_password`, `oidc_client_secret`, `access_token`, `id_token`, `x-reviewer-key`, `internal_idempotency_key`).
  - **Node flow:** `verify_identity -> prepare_refund -> submit_and_evaluate` (or resume existing `action_id` without re-submitting) `-> [wait_for_approval | execute_authorized | blocked] -> [handle_unknown_outcome] -> emit_summary`.
  - **Approval resume:** Reuses the exact same `action_id` and `idempotency_key` (`--resume-action-id`).
  - **On `UNKNOWN`:** Calls `inspect_unknown_outcome()` (read-only diagnosis + optional recovery decision request with `--request-recovery-decision`). **Never retries.**

> **Honest limitation:** This boundary protects the demonstrated integration; it cannot stop a separate process outside AgentGuard if that process is directly given Stripe credentials. True enforcement requires keeping provider keys strictly inside AgentGuard's isolated server environment.

---

## 5. SDK & REST Boundary (`sdk/python/agentguard/`)

- External agents connect over HTTP/HTTPS via `AgentGuardClient` (`httpx.Client`) using `Authorization: Bearer ag_{env}_{prefix}.{secret}`.
- `ActionsResource.submit()` requires explicit caller `idempotency_key` and never regenerates it.
- Network/timeout errors raise `AgentGuardTransportError`, mapped by `ProtectedTool` and `agentguard_node.py` to **`ProtectedToolOutcome.UNKNOWN`**—never triggering an automatic `POST` retry.
- `sdk/python/agentguard/` is intentionally thin: zero duplicated policy, risk, approval, diagnosis, or recovery logic.

---

## 6. 25 Technical Interview Q&As

1. **What is the difference between an LLM, a workflow, and an AI agent?** An LLM generates text/tool proposals; a workflow executes a predetermined graph; an agent uses an LLM inside a loop to decide next steps/tool calls dynamically.
2. **Why isn't AgentGuard an agent framework?** Orchestrators solve reasoning and routing; AgentGuard solves authorization, safe execution, verification, diagnosis, and recovery across *any* orchestrator.
3. **What is tool calling in AI agents?** Structured output where the model proposes a function name and arguments for external execution—always untrusted input requiring server-side validation.
4. **Why shouldn't an LLM hold Stripe or DB credentials directly?** Prompt injection, hallucination, or retry bugs can immediately cause irreversible financial loss or data exposure.
5. **How does `ProtectedTool` prevent bypass?** It never accepts a local execution callable; every execution runs solely via `POST /api/v1/actions/{id}/execute` against server-registered adapters.
6. **Why can't `AgentGuardClient` live in LangGraph state?** LangGraph state may be serialized, checkpointed, or logged; storing the client or `api_key` inside state risks leaking credentials.
7. **What does `assert_no_secrets_in_state()` check?** Rejects keys matching `FORBIDDEN_STATE_KEYS` (`api_key`, `reviewer_key`, `authorization`, `password`, `secret`, `api_key_pepper`), raising `ProtectedExecutionBypassError`.
8. **How does `assert_clean_refund_state()` extend that?** It recurses into nested dicts/lists (up to depth 6) and also blocks `stripe_test_api_key`, `database_url`, `postgres_password`, `oidc_client_secret`, tokens, `x-reviewer-key`, and `internal_idempotency_key`.
9. **What are the outcomes in `ProtectedToolOutcome`?** `EXECUTED`, `APPROVAL_REQUIRED`, `DENIED`, `BLOCKED`, `FAILED`, `UNKNOWN`, and `ERROR`.
10. **What happens when an agent calls `submit_and_evaluate` and gets `APPROVAL_REQUIRED`?** Execution stops immediately without calling `/execute`; the graph returns `approval_id` or enters bounded polling (`poll_action_until_decided`).
11. **Why is polling bounded?** Prevents infinite loops and runaway API/Redis load if a reviewer never approves (`max_poll_attempts`, default `30`, max `300`).
12. **What happens when a LangGraph run resumes after human approval?** It passes `--resume-action-id` and the **same** `idempotency_key`, skipping re-submission and preventing duplicate actions.
13. **What happens if `POST /actions` hits a transport timeout?** `ProtectedTool` returns `ProtectedToolOutcome.UNKNOWN` without regenerating the key or retrying blindly; retrying later with the *same* `Idempotency-Key` safely replays or creates once.
14. **What happens if `POST /execute` hits a transport timeout?** Graph routes to `handle_unknown_outcome` (read-only diagnosis/recovery inspection) and **never** calls `/execute` again.
15. **Can an LLM override a policy `DENY`?** No. `PolicyEvaluator` is deterministic, versioned, and default-deny; the agent receives `DENIED` / `BLOCKED` and cannot mutate policies.
16. **Can an agent self-approve its own pending approval?** No. Approval endpoints require separate reviewer/operator credentials (`REVIEWER_AUTH_MODE`), never agent API keys.
17. **Why separate `sdk/python/agentguard/` from `integrations/langgraph/`?** Teams using n8n, custom Python, or another framework can adopt the minimal SDK (`httpx` + `pydantic`) without pulling in LangGraph.
18. **How is LangGraph kept reproducible without destabilizing the backend?** Locked inside the optional `integrations` dependency group in root `pyproject.toml` (`uv sync --group integrations`), leaving plain `uv sync` minimal.
19. **Why does `RefundRequest` reject `bool` and `float` amounts?** In Python `isinstance(True, int)` is `True`, and floating-point currency invites rounding bugs; Stripe expects exact positive integer minor units.
20. **Why require `payment_intent_id` XOR `charge_id`?** Matches Stripe's refund API target semantics and enables deterministic `TARGET_MISMATCH` verification afterward.
21. **How does AgentGuard handle hallucinated `action_type` values?** `AdapterRegistry` fails closed with `422 UNSUPPORTED_ACTION_TYPE` (never runs a fallback or arbitrary function).
22. **Can an agent inspect another agent's actions?** No. Gateway/SDK queries scope strictly by authenticated `agent_id`, returning `404` on cross-agent lookups.
23. **How are `RefundAgentRunner` inputs protected from direct `.invoke()` bypass?** The raw compiled graph is encapsulated inside `RefundAgentRunner` so supported library and CLI callers both pass through input and secret validation first.
24. **What does the local demo provider do?** `examples/local_stripe_provider/server.py` is a loopback-only (`127.0.0.1`) deterministic test server modeling `succeed`, `hang_after_create`, and error modes with zero external calls.
25. **What is still outside AgentGuard's guarantee?** AgentGuard cannot prevent a rogue tool outside its boundary from calling external APIs if given direct credentials, and it does not validate semantic truthfulness of customer claims (e.g., whether a package was really damaged).

---

## 7. Practical Debugging Scenarios

| Scenario | Check First | Root Cause / Safe Fix |
| --- | --- | --- |
| **`ProtectedExecutionBypassError` on graph start** | `assert_clean_refund_state()` (`examples/langgraph_refund_agent/agent.py`) & `FORBIDDEN_STATE_KEYS` | Caller placed a credential key (e.g. `api_key`, `database_url`, `stripe_test_api_key`) inside graph state. Pass credentials strictly via `AgentGuardClient` closure / env. |
| **Graph returns `BLOCKED` with `UNSUPPORTED_ACTION_TYPE`** | `build_adapter_registry(get_settings())` (`app/modules/execution/adapters/registry.py`) | API/worker started without `STRIPE_REFUND_ADAPTER_ENABLED=true` or action type unregistered (`MockExecutionAdapter` disabled in `staging`/`production`). |
| **Graph stalls waiting for approval** | `poll_action_until_decided` bounds & `GET /api/v1/approvals/pending` (reviewer auth) | Approval still `PENDING` or `EXPIRED`; approve via reviewer endpoint or check `max_poll_attempts`. |
| **Resume creates a `409 IDEMPOTENCY_KEY_CONFLICT`** | Compare caller `RefundRequest` fields & `--idempotency-key` | Caller modified `amount`, `order_id`, or `reason` while reusing the old key. Keep payload immutable on resume or start a new action with a new key. |
| **Graph returns `UNKNOWN` after execute** | `GET /api/v1/executions/{id}/diagnosis` & `GET /actions/{id}/execution` | Transport timeout, `HardExecutionTimeout`, or Stripe `pending` status. Inspect and reconcile—**never** re-invoke `/execute` blindly. |
| **SDK import error in LangGraph script** | Check `uv sync --group integrations` + `uv pip install -e ./sdk/python` | Plain `uv sync` strips unmanaged editable SDK installs; reinstall `-e ./sdk/python` after `uv sync`. |

---

## 8. Spoken Explanations

### 2-Minute Explanation (AI Agents & LangGraph)
> "AI agents are great at reasoning and proposing tool calls, but an LLM should never hold live payment credentials or decide on its own when to retry a timed-out refund. In AgentGuard, an external LangGraph workflow connects through a thin `ProtectedTool` wrapper and Python SDK. Critically, `ProtectedTool` never accepts a local business callable—every side effect has to go through AgentGuard's REST API and server-side adapter registry. Credentials stay inside the client closure, never in checkpointable LangGraph state, and our refund agent enforces recursive secret-key rejection before the graph runs. If approval is required, the graph pauses cleanly and resumes later with the exact same `action_id` and `idempotency_key`. If execution times out, it maps to `UNKNOWN` and inspects diagnosis read-only—never retrying blindly."

### 5-Minute Walkthrough Outline
1. **LLM vs. Workflow vs. Agent (0:45):** Why tool calls are untrusted proposals.
2. **Middleware boundary (0:45):** Why AgentGuard complements LangGraph rather than replacing it; zero LLM security decisions.
3. **`ProtectedTool` & secret-free state (1:15):** `integrations/langgraph/`, closed-over `AgentGuardClient`, `FORBIDDEN_STATE_KEYS`, `ProtectedToolOutcome`.
4. **Refund agent flow (1:30):** `RefundRequest`, `RefundAgentRunner`, `--no-wait` / `--resume-action-id`, `handle_unknown_outcome`.
5. **Limits & testing (0:45):** Credential-isolation assumption, `test_langgraph_integration.py` & `test_langgraph_refund_agent_integration.py`, optional `integrations` uv group.

---

## Related Documentation

- [Project Architecture Interview Guide (Step 9G-1)](README.md)
- [Backend, FastAPI, SDK & Integration Guide (Step 9G-2)](backend-and-sdk.md)
- [Database Design, PostgreSQL & Redis Guide (Step 9G-3)](database-and-redis.md)
- [Week 6 LangGraph Integration](../week6-langgraph-integration.md)
- [Week 6 Python SDK](../week6-python-sdk.md)
- [Week 8 End-to-End Demo Guide](../week8-end-to-end-demo-guide.md)
