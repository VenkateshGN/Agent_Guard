# AgentGuard — Week 6 Step 6A: Python SDK

> Documents the **implemented** Python SDK (`sdk/python/agentguard/`) and runnable example (`examples/python_agent/submit_action.py`). LangGraph/n8n adapters and the React dashboard are **not** started.

## 1. Architecture

```text
External Python Agent
  └─► AgentGuardClient (sdk/python/agentguard/)
        ├── .agents      -> GET /api/v1/agents/me
        ├── .actions     -> POST/GET /api/v1/actions, /evaluate, /evaluation,
        │                   /risk-assessments, /execute, /execution, /execution/attempts
        ├── .executions  -> GET /api/v1/executions, /executions/{id}/diagnosis
        └── .recovery    -> POST/GET /api/v1/executions/{id}/recovery-decisions,
                            GET /api/v1/recovery-decisions/{id}
```

The SDK is a thin REST client with zero duplicated safety, policy, risk, approval, execution, diagnosis, or recovery logic. Reviewer-only endpoints (`/approvals/*`, `/verify`, `/reconcile`, `/sweep-stale`, `/approve`, `/deny`, `/cancel`, recovery `/execute`) are intentionally excluded from the agent SDK.

---

## 2. Installation & Development Usage

Dependencies: `httpx>=0.28,<1.0` and `pydantic>=2.9,<3.0` (already present in the repo environment).

```powershell
# Editable install from sdk/python (optional)
uv pip install -e sdk/python

# Or run directly using PYTHONPATH
$env:PYTHONPATH = "sdk/python"
```

---

## 3. Authentication Configuration (No Hardcoded Secrets)

Configure via environment variables:

```powershell
$env:AGENTGUARD_BASE_URL = "http://127.0.0.1:8000"
$env:AGENTGUARD_API_KEY = "<provisioned-agent-api-key>"
$env:AGENTGUARD_TIMEOUT_SECONDS = "15"
```

```python
from agentguard import AgentGuardClient

with AgentGuardClient.from_env() as client:
    me = client.agents.me()
    action = client.actions.submit(
        action_type="payment.refund",
        name="Refund order",
        idempotency_key="refund-ord-1001-attempt-1",
        requested_payload={"order_id": "ord-1001", "amount": 25, "currency": "USD"},
    )
    status = client.actions.get(action.id)
```

---

## 4. Idempotency & Reliability Guarantees

- `actions.submit()` requires an explicit caller-supplied `idempotency_key` (validated non-blank, `<= 255` chars, no control chars).
- The SDK **never** auto-generates or rotates `idempotency_key` on retries.
- The SDK **never** blindly retries POST requests on network/timeout errors.
- All requests use a bounded timeout (`0.1..120.0` seconds; default `15.0`).
- HTTP `200`/`201` indicates AgentGuard accepted/returned the resource — **not** that an external side effect succeeded. Always inspect `action.status` / `execution.status`.

---

## 5. Error Handling & Secret Redaction

All HTTP errors map cleanly from AgentGuard's canonical `{"error": {"code", "message", "correlation_id", "details"}}` envelope:

- `401` → `AgentGuardAuthError`
- `403` → `AgentGuardAuthorizationError`
- `404` → `AgentGuardNotFoundError`
- `400` / `422` → `AgentGuardValidationError`
- `409` (`IDEMPOTENCY_KEY_CONFLICT`) → `AgentGuardIdempotencyConflictError`
- `409` (other) → `AgentGuardConflictError`
- `429` → `AgentGuardRateLimitError`
- `5xx` → `AgentGuardServerError`
- Connection failure → `AgentGuardConnectionError` (`AgentGuardTransportError`)
- Timeout → `AgentGuardTimeoutError` (`AgentGuardTransportError`)

`api_key` is excluded from `repr()` and scrubbed (`[REDACTED]`) from exception messages and `details`.

---

## 6. Known Limitations / Missing Backend Capabilities

- **No standalone agent approval endpoint:** `actions.get_approval(action_id)` reads `approval` embedded inside `GET /api/v1/actions/{action_id}/evaluation`.
- **No standalone `GET /api/v1/executions/{execution_id}` for agents:** use `actions.get_execution(action_id)` or `executions.list()`.
- **Synchronous client only:** async `httpx.AsyncClient` support is deferred until needed.
- **No automated retries:** callers must explicitly decide when to retry using the same `idempotency_key`.
