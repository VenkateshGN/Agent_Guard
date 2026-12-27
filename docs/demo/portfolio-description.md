# AgentGuard — Portfolio Video Description & Presentation Copy

Ready-to-paste copy for GitHub, YouTube, Loom, LinkedIn, or technical interview portfolios once the demo video is recorded.

---

## Short Tagline (1–2 sentences)

> **AgentGuard** is deterministic safety, execution-verification, and intelligent-recovery middleware for AI agents—preventing unsafe actions before execution and avoiding blind duplicate retries after ambiguous timeouts.

---

## Full Video Description (GitHub / YouTube / Loom)

```text
AgentGuard — AI Agent Safety, Execution Verification & Intelligent Recovery Middleware

"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"

When AI agents interact with sensitive business systems (like refunds or payouts), timeouts and lost responses create a dangerous trap: blindly retrying can double-execute a real side effect. AgentGuard sits between your existing AI agents (LangGraph, Python SDK, custom REST agents) and sensitive external APIs—never replacing your orchestrator and never delegating security decisions to an LLM.

In this 6-minute walkthrough, you will see:
- How AgentGuard separates caller idempotency from internal execution keys
- Deterministic Safety, Policy (default-deny), Risk (0-100), and Human Approval gates
- Three-phase Execution Controller with subprocess hard-timeout isolation
- Scenario A: Successful refund verified independently against downstream state
- Scenario B1: Known-reference timeout diagnosed as UNKNOWN/POTENTIALLY_EXECUTED and reconciled safely by a durable PostgreSQL worker (0 blind retries)
- Scenario B2: Unknown-reference hung POST terminated by hard timeout and escalated safely without guessing lookup IDs or assuming absence
- Read-only React + TypeScript observability dashboard (lifecycle, diagnosis, recovery, audit)

All demonstrations use local synthetic data and a loopback Stripe-compatible test provider—zero live payment credentials or real financial transactions.

Chapters:
0:00 Introduction & Problem Statement
0:45 Architecture & Trust Boundaries
1:35 Scenario A — Successful Verified Refund
2:40 Scenario B1 — Known-Reference Timeout & Safe Reconciliation
3:55 Scenario B2 — Unknown-Reference Timeout & Safe Escalation
4:55 Dashboard Tour (Lifecycle, Diagnosis, Recovery & Audit)
5:40 Engineering Summary & Honest Limitations

Repository: https://github.com/VenkateshGN/Agent_Guard
Architecture Docs: docs/architecture/README.md
Reproducible Demo Guide: docs/week8-end-to-end-demo-guide.md

Honest Current Limitations:
- Stripe integration is Test Mode only and hard-blocked in APP_ENV=production.
- Not approved for unsupervised real-money production transactions.
- Dashboard UI currently supports legacy_shared_key/hybrid login (OIDC-only BFF/PKCE UI is not yet implemented).
- Outbound URL validation is structural (no fetch-time DNS-rebinding IP pinning).
```

---

## LinkedIn / Recruiter Summary (Concise)

```text
Built AgentGuard — middleware that makes AI-agent tool execution safer and more reliable.

Instead of letting an agent call sensitive APIs directly, AgentGuard enforces:
1. Validate Before Execution (safety checks, versioned default-deny policies, deterministic 0–100 risk scoring, human approval)
2. Verify After Execution (independent downstream state verification)
3. Recover Intelligently (hard subprocess timeouts, fail-closed UNKNOWN handling, attempt-scoped diagnosis, reconciliation before retry)

Stack: Python 3.12, FastAPI, PostgreSQL 16 (Alembic), Redis 7 (Lua rate limiting), OpenTelemetry, Prometheus, Docker Compose, React 18, TypeScript, Vite, LangGraph, custom Python SDK.

Verified with 700+ automated backend tests (unit, security, Redis, and live PostgreSQL integration/failure-injection suites) plus full architecture diagrams and a reproducible demo guide.

Note: Stripe adapter is strictly Test Mode only; all demos run locally with synthetic data.

Code & architecture: https://github.com/VenkateshGN/Agent_Guard
```

---

## Key Interview Talking Points

- **Why `UNKNOWN` ≠ `FAILED`:** A network timeout or subprocess kill never proves zero side effects; `ExecutionState` intentionally has no `TIMEOUT` state so ambiguous attempts stay `UNKNOWN` until reconciled.
- **Why three-phase execution matters:** DB row locks (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) are never held across external HTTP I/O, preventing pool exhaustion while preserving concurrency safety via `SKIP LOCKED` + `claim_generation` fencing.
- **Why no blind retry on Stripe:** `StripeRefundTestAdapter` sets `supports_authoritative_absence = False` and `supports_retry_after_absent = False`; missing `external_reference` escalates instead of fabricating lookups.
- **Security hardening:** Peppered HMAC-SHA256/512 agent keys, mandatory OIDC/JWT (`RS256`/`ES256`, RSA ≥ 2048, EC P-256) in `production`, Redis fail-closed throttling on financial/approval/retry/auth-failure scopes, structural outbound URL validation with isolated OTLP HTTP opt-in, bounded streaming HTTP reads, and centralized secret/traceback redaction.
