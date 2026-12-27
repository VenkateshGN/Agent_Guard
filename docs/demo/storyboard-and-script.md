# AgentGuard Demo Storyboard & Narration Script

- **Target Runtime:** `6:15` (fits cleanly within 5–7 minutes)
- **Format:** `1920×1080`, `30 fps`, clean dark theme, synthetic local data only
- **Audience:** GitHub visitors, recruiters, backend / AI-ML engineers, open-source contributors
- **Core Question:** *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*

---

## Segment 1 — Introduction & Problem Statement (`0:00–0:45`)

- **On Screen:**
  - `0:00–0:15`: Root `README.md` header and tagline rendered cleanly.
  - `0:15–0:30`: Scroll to the three core principles (*Validate Before Execution*, *Verify After Execution*, *Recover Intelligently*).
  - `0:30–0:45`: Brief visual callout of `dashboard-overview.png` showing `Failed Executions (0)` vs. `Unknown Executions (1 — Ambiguous — NOT failed)`.
- **Narration:**
  > "Hi, I'm demonstrating AgentGuard — AI-agent safety, execution verification, and intelligent recovery middleware. When AI agents trigger real business operations like refunds or payouts, two things go wrong: executing an unsafe action, or blindly retrying a request after a timeout when the provider already committed the side effect. AgentGuard answers one central question: *is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?* It is not a chatbot, an LLM, or an orchestration framework like LangGraph — your agent decides *what* to propose, while AgentGuard deterministically validates before execution, verifies after execution, and recovers intelligently."

---

## Segment 2 — Architecture Walkthrough (`0:45–1:35`)

- **On Screen:**
  - `0:45–1:15`: `docs/architecture/system-architecture.md` rendered Mermaid diagram — trace left-to-right: *External LangGraph Agent → Python SDK → FastAPI Gateway & Auth → Safety / Policy / Risk / Human Approval → 3-Phase Execution Controller → Subprocess Isolation Runner → External Provider*, then highlight PostgreSQL, Redis, and the async Background Worker.
  - `1:15–1:35`: Quick flash of `docs/architecture/execution-and-recovery.md` state machine highlighting that `ExecutionState` has `UNKNOWN`, **not** `TIMEOUT` (`TIMEOUT` is recorded on `ExecutionAttempt`).
- **Narration:**
  > "Here is the real implemented architecture. An external LangGraph agent never calls Stripe or holds provider credentials — it talks only to AgentGuard through the Python SDK using a peppered HMAC API key. Every request passes through ASGI security middleware, Redis-backed distributed rate limiting — which fails closed on financial scopes — and deterministic Safety, Policy, and Risk engines. Sensitive actions pause for human approval. Once approved, the Execution Controller uses a three-phase boundary: it releases database locks before calling the provider inside an isolated subprocess with a hard timeout, sending AgentGuard's own stable internal idempotency key. Afterward, independent verification compares downstream state, and a PostgreSQL-backed background worker handles reconciliation using `SKIP LOCKED` leasing. Critically, no LLM ever authorizes a security decision or a retry."

---

## Segment 3 — Scenario A: Successful Refund (`1:35–2:40`)

- **On Screen:** Split screen: `Agent` terminal + `Provider` state terminal.
- **Commands (from `docs/week8-end-to-end-demo-guide.md` §9):**
  1. Reset local Stripe-compatible provider (`succeed` mode):
     `Invoke-RestMethod -Method Post http://127.0.0.1:9110/_demo/reset`
  2. Run external LangGraph agent (`--no-wait`):
     `uv run python -m examples.langgraph_refund_agent.agent --order-id ORD-A-1001 --amount 2500 --currency USD --payment-intent-id pi_demo_a_123456 --idempotency-key refund-demo-a-001 --no-wait`
  3. Approve via reviewer endpoint (`POST /api/v1/approvals/<APPROVAL_ID>/approve`).
  4. Resume agent with the same `--resume-action-id <ACTION_ID>` and `--idempotency-key refund-demo-a-001`.
  5. Trigger `POST /api/v1/executions/<EXECUTION_ID>/verify`.
  6. Show `GET http://127.0.0.1:9110/_demo/state` → `side_effect_count: 1`, `post_request_count: 1`, `lookup_count: 1`, `refund_ids: ["re_demo_000001"]`.
- **Narration:**
  > "Let's start with Scenario A — the happy path using a local loopback Stripe-compatible test provider with zero real money or network calls. Our standalone LangGraph agent requests a $25 USD refund. Because our policy requires human oversight, AgentGuard returns `APPROVAL_REQUIRED` and stops before touching the provider. Once a reviewer approves it, we resume the agent with the same action ID and caller idempotency key. AgentGuard executes the refund once inside an isolated subprocess, records `re_demo_000001`, and then verifies downstream state independently — confirming `amount`, `currency`, `order_id`, and `payment_intent_id` all match. Checking the provider state confirms exactly one refund side effect, one POST request, and one verification lookup."

---

## Segment 4 — Scenario B1: Known-Reference Ambiguous Timeout & Safe Reconciliation (`2:40–3:55`)

- **On Screen:** `Agent` terminal running the deterministic E2E test (`docs/week8-end-to-end-demo-guide.md` §10):
  ```powershell
  uv run pytest tests/integration/test_week8_e2e_stripe_scenarios.py -k scenario_b1 -v
  ```
- **Highlight on screen:**
  - `ExecutionAttempt #1`: immutable `TIMEOUT` (`HardExecutionTimeout`).
  - `Execution`: `UNKNOWN` (with known `external_reference = re_demo_000001`).
  - Diagnosis: `NETWORK_TIMEOUT` / `HIGH` / `POTENTIALLY_EXECUTED`.
  - Recovery decision: `RECONCILE` (never `RETRY`).
  - Background worker resolves via `GET /v1/refunds/re_demo_000001` → `SUCCEEDED` → independent `verify()` → `VERIFIED`.
  - Provider state: `side_effect_count = 1`, `post_request_count = 1`, `lookup_count = 2` (1 reconcile + 1 verify), `0` blind retries.
- **Narration:**
  > "Now let's break things. In Scenario B1, the provider commits the refund and returns a reference ID, but the attempt hits a timeout and finishes ambiguous. Notice AgentGuard does *not* mark the execution failed and does *not* retry. The attempt remains immutable as `TIMEOUT`, the logical execution stays `UNKNOWN`, and the Failure Diagnosis Engine classifies it as `NETWORK_TIMEOUT` with certainty `POTENTIALLY_EXECUTED` — proposing `RECONCILE`. The durable background worker claims the reconciliation job, looks up the known refund reference via `GET`, confirms it succeeded, and verification settles it cleanly. Total refunds created: still exactly one. Zero blind retries."

---

## Segment 5 — Scenario B2: Unknown-Reference Timeout & Safe Escalation (`3:55–4:55`)

- **On Screen:** Switch local provider to `hang_after_create` (`hang_seconds: 12.0` with API timeout override `6.0` for reliable Windows cold-start timing, or run `uv run pytest tests/integration/test_week8_e2e_stripe_scenarios.py -k scenario_b2 -v`).
- **Commands (manual path, `docs/week8-end-to-end-demo-guide.md` §11):**
  1. Reset provider & switch to `hang_after_create`.
  2. Submit, approve, and resume agent with `--request-recovery-decision`.
  3. Show `GET /api/v1/executions/<EXECUTION_ID>/diagnosis` → `POTENTIALLY_EXECUTED`, `may_have_executed: true`, `recovery_action: "RECONCILE"`.
  4. Show `GET http://127.0.0.1:9110/_demo/state` → `side_effect_count: 1`, `post_request_count: 1`, `lookup_count: 0`.
  5. Trigger `POST /reconcile` twice (respecting backoff): Attempt #1 → `INDETERMINATE` (`UNKNOWN`); Attempt #2 → `ESCALATED` (`ActionRequest.ESCALATED`).
- **Narration:**
  > "Scenario B2 is the hardest case in distributed systems: the provider creates the refund, then hangs *before* returning any refund ID. AgentGuard's subprocess runner kills the hung worker at the hard deadline. Now we have one real refund at the provider, but `external_reference` is `NULL`. Because `StripeRefundTestAdapter` conservatively sets `supports_authoritative_absence = False`, AgentGuard refuses to guess a lookup ID or assume the request failed. Reconciliation returns `INDETERMINATE`, enforces backoff, and escalates safely to a human operator after reaching `reconciliation_max_attempts` — keeping side effects at exactly one with zero duplicate refunds and zero guessed lookups."

---

## Segment 6 — Dashboard Tour (`4:55–5:40`)

- **On Screen:** Smooth tour of `http://localhost:5173` (or the captured `docs/images/*.png` sequence):
  1. **Overview (`/`)** — point at `Unknown Executions (Ambiguous — NOT failed)`.
  2. **Actions (`/actions`)** — open detail drawer: Policy, Risk Score (`51 / 100 HIGH`), Approval, Execution (`UNKNOWN`), note raw payload & idempotency key omission.
  3. **Execution Details (`/executions/:id`)** — show Failure Diagnosis (`NETWORK_TIMEOUT`, `POTENTIALLY EXECUTED`, `RECONCILE`, structured evidence) and unified chronological timeline.
  4. **Recovery Center (`/recovery`)** — show all 6 strategies (`RETRY`, `RECONCILE`, `COMPENSATE`, `WAIT`, `ESCALATE`, `NO_ACTION`).
  5. **Audit Logs (`/audit-logs`)** — show `ACTION` / `EXECUTION` scope badges and actor attributions (`AGENT`, `POLICY_ENGINE`, `SYSTEM`, `HUMAN`, `RECOVERY_ENGINE`).
- **Narration:**
  > "Operators investigate everything through the read-only React dashboard, powered by 12 sanitized allowlist APIs — raw payloads and internal idempotency keys are never exposed. On the Overview, ambiguous `UNKNOWN` outcomes are separated explicitly from confirmed failures. Clicking any action shows its policy decision, risk score, and approval context. On Execution Details, the Failure Diagnosis Engine explains *why* the outcome is uncertain with structured evidence, and the Recovery Center tracks governed decisions. Finally, the append-only Audit Log records every step chronologically across system, policy, recovery, and human actors."

---

## Segment 7 — Conclusion: Contributions & Honest Limitations (`5:40–6:15`)

- **On Screen:** `README.md` Security & Limitations / Project Status section.
- **Narration:**
  > "Over nine milestones, AgentGuard delivers deterministic pre-execution governance, subprocess-isolated execution, independent outcome verification, attempt-scoped failure diagnosis, Redis distributed rate limiting, OIDC/JWT and RBAC on the backend, a PostgreSQL-backed reconciliation worker, a Python SDK, LangGraph integration, and a read-only observability dashboard — backed by over 700 automated backend tests. I'm equally explicit about current limits: the Stripe adapter is Test Mode only and hard-blocked in production, the dashboard login UI currently supports legacy/hybrid modes rather than OIDC-only PKCE, DNS-rebinding IP pinning is deferred, and AgentGuard is not yet approved for unsupervised real-money transactions. Check out the architecture diagrams and reproducible Week 8 demo guide in the GitHub repo — thanks for watching!"
