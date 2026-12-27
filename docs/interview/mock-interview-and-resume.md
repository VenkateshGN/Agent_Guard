# AgentGuard — Mock Interview, System Design, Resume & Portfolio Guide

Final Week 9 Step 9G preparation handbook for **AgentGuard** (`week9-security-hardening`, commit `2a53953`). Every file path, class, function, config default, test result, and count is verified against the repository. No fabricated metrics, user counts, production traffic, or unsupported production claims are included.

---

## 1. Project Introductions (Natural Spoken Formats)

### 60-Second Pitch
> "I built **AgentGuard**, deterministic middleware that makes AI-agent tool execution safe and recoverable. When an agent calls a sensitive API like a payment refund, two things go wrong: running an unsafe action, or blindly retrying after a timeout when the refund already went through. AgentGuard sits between an existing agent—such as a LangGraph workflow using my Python SDK—and external tools. It validates safety, versioned default-deny policies, a 0–100 risk score, and human approval before execution; runs approved calls inside an isolated subprocess with a hard timeout; verifies downstream state afterward; and treats timeouts as **`UNKNOWN`** rather than `FAILED`, reconciling via a durable PostgreSQL worker instead of blind-retrying. It's built with Python 3.12, FastAPI, PostgreSQL 16, Redis 7, and React/TypeScript, backed by 708 passing backend tests. Stripe integration is strictly Test Mode and hard-blocked in production."

### 2-Minute Explanation
> "AgentGuard answers one core question: *is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?*
>
> Instead of replacing orchestrators like LangGraph or n8n, AgentGuard acts as an independent middleware boundary. External agents never hold payment or database credentials—they submit proposals over HTTP using peppered HMAC API keys. Every action flows through deterministic Safety, Policy, and Risk engines, pausing for human approval when required. Approved actions execute via a three-phase controller that releases database locks before invoking the provider inside a subprocess with hard timeout isolation and AgentGuard's own stable internal idempotency key.
>
> Afterward, independent verification checks downstream state. When a provider call times out or crashes midway, AgentGuard deliberately records the logical execution as `UNKNOWN`—never `FAILED`—diagnoses it as `POTENTIALLY_EXECUTED`, and routes it to a PostgreSQL `SKIP LOCKED` background worker for reconciliation using monotonic `claim_generation` fencing. On Stripe, where absence can't be proven without a refund ID, lost responses safely escalate instead of guessing lookups or double-refunding. Everything is exposed through 12 sanitized, read-only dashboard endpoints in React and TypeScript."

### 5-Minute Architecture Walkthrough
1. **Context & Trust Boundary (0:45):** Untrusted external LangGraph/Python agent → `sdk/python/agentguard/` → `Bearer ag_...` (no Stripe/DB/reviewer secrets in agent env or graph state).
2. **Edge, Auth & Rate Limiting (0:45):** Pure ASGI `SecurityHeadersMiddleware` + `RequestBodySizeLimitMiddleware` (1 MiB) → `OIDCVerifier`/`JWKSCache` (`RS256`/`ES256`, RSA ≥ 2048, EC P-256, 128 KiB cap) & 4-role RBAC → Redis 7 atomic Lua fixed-window rate limiting (fail-closed on financial/approval/retry/auth-failure scopes; fail-open on read-only diagnosis/reconciliation).
3. **Deterministic Governance (0:45):** `SafetyEngine` → versioned `PolicyEvaluator` (default-deny) → `assess_risk()` (6 weights summing to 100, thresholds `25`/`50`/`80`) → `ApprovalService`. Zero LLM authority.
4. **Three-Phase Isolated Execution & Verification (1:00):** Phase 1 commits `EXECUTING`/`STARTED`; Phase 2 runs `SubprocessExecutionRunner` outside DB locks with `executions.idempotency_key`; Phase 3 persists outcome atomically; `verification.py` + `expected_state.py` check returned state (`TARGET_MISMATCH` for wrong `payment_intent_id`/`charge_id`).
5. **Diagnosis, Recovery & Worker (1:00):** `FailureClassifier` → `RecoveryPolicyEvaluator` (attempt-scoped `ABSENT`/`FAILED` evidence, `C-01`/`M-04`, `APPROVED` retention) → `app/workers/` (`SKIP LOCKED`, `claim_generation`, bounded `LeaseHeartbeat`, `defer_job()`).
6. **Observability & Honest Limits (0:45):** Append-only `audit_events`, `RedactingSpanExporter`, `RedactingTextFormatter`, `SecretStr` settings incl. `redis_url`, structural `url_security.py`, non-root Docker images (`UID 10001`), Test Mode boundary, and deferred items.

### "Why did you build AgentGuard?"
> "Most AI-agent demos stop at happy-path tool calling. In real backend systems, the interesting problems start when an agent *can* move money and the network drops halfway through. I wanted to build a project that combines AI-agent integration with serious backend and distributed-systems engineering: deterministic authorization, idempotency, subprocess isolation, reconciliation, security hardening, and honest reliability semantics."

### "What makes it different from an ordinary agent framework?"
> "Agent frameworks like LangGraph orchestrate *reasoning*—prompts, memory, and graph routing. They aren't security or execution-control boundaries. AgentGuard never runs an LLM, never routes prompts, and never trusts an agent to decide when to retry a financial call. It wraps sensitive tools across *any* orchestrator behind deterministic policy, risk, human approval, and recovery engines."

---

## 2. 42 Project-Specific Technical Interview Questions & Answers

### Architecture & Design
1. **Why a modular monolith?** All governance, execution, attempt, recovery, and audit writes share one PostgreSQL 16 ACID transaction boundary with canonical row-lock ordering (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`). Microservices would prematurely replace local ACID guarantees with distributed sagas.
2. **How do API and worker stay consistent?** Both instantiate `build_adapter_registry(get_settings())` (`app/modules/execution/adapters/registry.py`), preventing drift between synchronous execution and asynchronous reconciliation.
3. **Why separate routers, services, and repositories?** Routers handle HTTP/headers/rate limits; services manage workflows/locks/transactions; repositories isolate SQLAlchemy queries (`AuditRepository` is append-only; queries scope by `agent_id`).
4. **Why no LLM inside AgentGuard?** Security, authorization, risk scoring, and retry decisions must be reproducible, auditable, and immune to prompt injection.
5. **What is the core reliability invariant?** Never convert an ambiguous timeout, crash, or lost response into a confirmed zero-side-effect `FAILED` outcome.

### FastAPI & Python Backend
6. **Why use `create_app()` instead of a bare global `app`?** Lets tests instantiate isolated FastAPI apps after clearing `get_settings.cache_clear()`.
7. **Why pure ASGI middleware over `BaseHTTPMiddleware`?** `RequestBodySizeLimitMiddleware` rejects oversized bodies (`413`) *before* JSON buffering/parsing, and `SecurityHeadersMiddleware` wraps even `400`/`413`/`500` responses without streaming deadlocks.
8. **How are exceptions normalized?** `_register_exception_handlers()` in `app/main.py` strips validation `input`, redacts `loc`/`msg`/`HTTPException.detail`, logs only `exc.__class__.__name__` on unexpected errors, and emits `{error: {code, message, correlation_id, details}}`.
9. **How does `Settings` protect sensitive config?** Uses Pydantic `SecretStr` (`database_url`, `redis_url`, `redis_password`, `api_key_pepper`, `reviewer_api_key`, `metrics_auth_token`, `rate_limit_key_secret`, `stripe_test_api_key`) so `repr()` and `model_dump()` mask secrets.
10. **How are production misconfigurations prevented?** `@model_validator`s plus `lifespan()` fail closed if `APP_ENV=production` lacks `REVIEWER_AUTH_MODE=oidc`, disables `RATE_LIMIT_ENABLED`, enables `STRIPE_REFUND_ADAPTER_ENABLED`, enables `OTEL_CONSOLE_EXPORTER`, sets `AUTH_FAILURE_AGENT` fail mode to `open`, or passes `http://` to OIDC/Stripe/OTLP (unless `OTEL_ALLOW_INSECURE_HTTP=true` for OTLP only).

### SDK & LangGraph Integration
11. **Why keep `sdk/python/agentguard/` separate from `integrations/langgraph/`?** Custom Python, n8n, or other agents can adopt the thin SDK (`httpx` + `pydantic`) without pulling in LangGraph.
12. **How does `AgentGuardClient` avoid accidental duplicates?** Requires explicit caller `idempotency_key` on `ActionsResource.submit()`, never regenerates keys, and never auto-retries `POST` on `AgentGuardTransportError`.
13. **How does `ProtectedTool` enforce the execution boundary?** Accepts `adapter_ref` as metadata only—never a local business callable—routing exclusively through `POST /api/v1/actions/{id}/execute`.
14. **Why isn't `AgentGuardClient` stored in LangGraph state?** LangGraph state may be logged or checkpointed. Closing over `client` plus `assert_no_secrets_in_state()` / `assert_clean_refund_state()` keeps credentials out of state.
15. **How does approval resumption work in `examples/langgraph_refund_agent/`?** Re-invokes `RefundAgentRunner` with `--resume-action-id` and the *same* `--idempotency-key`, skipping re-submission.

### Database Schema, PostgreSQL & Redis
16. **Why `VARCHAR + CHECK` instead of native PostgreSQL `ENUM`?** Avoids rigid `ALTER TYPE` migrations when adding or renaming lifecycle states (`enum_check_constraint()` in `app/db/base.py`).
17. **What are the key partial unique indexes?** `uq_approvals_one_pending_per_action` (`WHERE status = 'PENDING'`), `uq_recovery_decisions_one_active_per_execution` (`WHERE status IN ('PENDING', 'APPROVED')`), and `uq_background_jobs_active_dedup_key` (`WHERE status IN ('PENDING', 'RUNNING', 'RETRY_WAIT')`).
18. **Why the composite FK on `recovery_decisions`?** Guarantees `(execution_id, execution_attempt_id)` references an attempt belonging to that exact execution—not another execution.
19. **Why keep `executions` and `execution_attempts` separate?** One logical `Execution` maps to one `ActionRequest` (`uq_executions_action_id`), while immutable `execution_attempts` track every individual call without double-counting retries on dashboard charts.
20. **Why a Lua script in Redis 7?** Combines `INCR`, conditional `EXPIRE`, and defensive `TTL` repair atomically in one single-threaded execution (`app/core/rate_limit/lua/fixed_window.lua`).
21. **How does Redis pool invalidation handle password rotation?** `app/core/rate_limit/redis_client.py` keys the cached pool by a SHA-256 fingerprint of `redis_password` alongside `redis_url.get_secret_value()`.
22. **Why isn't Redis a readiness blocker in `/ready`?** PostgreSQL holds all durable state; failing `/ready` on Redis outage would take down healthy pods serving read-only diagnosis and reconciliation.

### Security, Auth & Redaction
23. **How are agent API keys stored and checked?** Generated as `ag_{env}_{prefix}.{secret}`, stored as peppered HMAC-SHA256/512, checked via `hmac.compare_digest()` with `perform_dummy_key_check()` for unknown prefixes.
24. **How does `JWKSCache` resist DoS?** Lock-free single-flight refresh (`_refresh_in_progress` + `threading.Event`), cooldown enforced even when empty/failing, `verify=True`, `follow_redirects=False`, 128 KiB streaming cap, RSA ≥ 2048, EC `SECP256R1`.
25. **Why validate JWT `typ` conservatively?** Accepts missing `typ`, `"JWT"`, and `"at+jwt"` while rejecting non-access tokens like `"logout+jwt"` without breaking standard IdPs.
26. **How does `X-Forwarded-For` parsing stop spoofing?** Walks right-to-left stripping `trusted_proxy_cidrs` (`app/core/rate_limit/dependencies.py`) rather than trusting the client-controllable leftmost IP.
27. **What does `app/core/url_security.py` block?** Unsupported schemes, blank hosts, invalid ports, embedded userinfo, fragments, query strings on base URLs, control chars, cloud metadata hosts (`metadata.google.internal`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `::ffff:169.254.169.254`), unspecified (`0.0.0.0`, `::`), multicast, and reserved IPs.
28. **Why fix bare `"pan"` in `app/core/redaction.py`?** Substring matching `"pan"` masked OpenTelemetry `"span_id"`; exact-token matching keeps `pan`/`card_pan` redacted and `span_id` observable.
29. **How does `RedactingSpanExporter` avoid fragile SDK coupling?** Reconstructs public OpenTelemetry `ReadableSpan`, `Event`, and `Status` objects—zero access to private `_dict`/`_lock` attributes.
30. **Why is `audit_events` described as "application-level append-only"?** `AuditRepository` exposes no update/delete methods, **but** PostgreSQL `BEFORE UPDATE OR DELETE` triggers are not yet added (deferred as `L-01`).

### Policy, Risk, Approval & Execution
31. **How does `PolicyEvaluator` resolve conflicts?** Deterministic priority ordering with default-deny semantics; conditional `DENY` policies fail closed on missing financial amounts (`H-01` fix).
32. **How is the 0–100 risk score computed?** `assess_risk()` (`app/modules/risk/scorer.py`) sums 6 weighted factors totaling 100 (`sensitivity: 25`, `financial: 30`, `reversibility: 15`, `target_criticality: 10`, `policy_posture: 10`, `context_completeness: 10`) into `LOW`/`MEDIUM` (25)/`HIGH` (50)/`CRITICAL` (80).
33. **Why require explicit `amount` on `StripeRefundPayload`?** Omitting `amount` on Stripe triggers a 100% full refund, bypassing `max_refund_amount_minor` and conditional `DENY` thresholds (`H-01`).
34. **Why does `StripeRefundTestAdapter` map `"pending"` refunds to `UNKNOWN`?** Pending refunds can later settle to `failed`/`canceled`; treating `pending` as `SUCCEEDED` prematurely marks incomplete refunds `COMPLETED` (`M-05`).
35. **How does `expected_state.py` protect verification?** Derives expected outcomes internally (never trusting the adapter); `StripeRefundTestAdapter.verify()` checks `payment_intent_id`/`charge_id` (`TARGET_MISMATCH`), `amount`, `currency`, and optional `order_id`.

### Recovery, Workers & Testing
36. **Why does `ExecutionState` have no `TIMEOUT` value?** `TIMEOUT` is an *attempt* outcome (`ExecutionAttemptStatus.TIMEOUT`). Logical `Execution.status` stays `UNKNOWN` so timeouts are never conflated with confirmed zero-side-effect failures.
37. **How does `StaleAttemptDetector` avoid batch starvation?** Pushes per-adapter cutoffs (`case(...)` on JSONB `request_metadata["adapter"].astext`) into SQL *before* `LIMIT` (`M-10.2`).
38. **Why `defer_job()` for early-woken `WAIT_RECOVERY` jobs?** Requeues into `RETRY_WAIT` without burning `attempt_count`, preventing premature dead-lettering while keeping `claim_generation` incrementing (`M-10.6`).
39. **How do fixed vs. exponential backoff differ in AgentGuard?** Reconciliation/recovery use fixed `30s` `next_retry_at` intervals; worker job retries use bounded exponential backoff (`5s..300s`) with 20% jitter.
40. **Why `MAX_STRIPE_RESPONSE_BYTES = 262_144` via streaming?** Caps both success and error responses before `json.loads()`, mapping oversized `200`/`4xx` responses safely to `UNKNOWN` (never falsely `FAILED`).
41. **What prevents orphan subprocesses on `KeyboardInterrupt`?** `SubprocessExecutionRunner.run()` places `try:` immediately after `Popen` and terminates/reaps live children + closes pipes + joins readers in `finally:` (`M-10.3`).
42. **Why isn't passing 708 tests equal to live production readiness?** Mocked/loopback tests prove contracts deterministically, but live production requires a real payment adapter, OIDC/BFF dashboard auth, WAL/PITR archiving, CI enforcement against skipped DB tests, and operational alerting.

---

## 3. 12 Challenging Interviewer Follow-Ups

1. **"Why not simply retry on timeout with exponential backoff?"**
   Without knowing whether the provider committed the refund, retrying risks double-refunding if the provider doesn't strictly honor idempotency keys across the failure window. Even with idempotency keys, reconciling first keeps financial state accurate and auditable.
2. **"How can you *ever* know whether a payment happened after a timeout?"**
   Only by asking the authoritative system of record (`GET /v1/refunds/{id}` when you have a reference, or provider-side lookup-by-idempotency-key/metadata—which is **not yet implemented** in MVP). When neither is possible, the honest state is `UNKNOWN` → `ESCALATED` for human investigation.
3. **"What if AgentGuard itself crashes right after the provider executes the refund?"**
   Phase 1 already persisted `Execution = EXECUTING` and `ExecutionAttempt = STARTED` before the call. On restart, `StaleAttemptDetector` sweeps the attempt to `UNKNOWN` after timeout + grace, and the worker schedules reconciliation. Because the response was lost, Stripe lacks `external_reference`, so it escalates safely instead of blind-retrying.
4. **"What if two workers claim the same job?"**
   `claim_due_jobs()` uses `SELECT ... FOR UPDATE SKIP LOCKED`, so concurrent workers get disjoint rows. If a lease expires and a second worker reclaims the row, `claim_generation` increments; conditional writes fence the stale first worker out.
5. **"What prevents an agent from bypassing AgentGuard?"**
   Inside the demonstrated integration, `ProtectedTool` accepts no local business callables and fails closed on unregistered actions. Globally, bypass prevention depends on **credential isolation**—only AgentGuard's server environment holds provider keys, never the agent host.
6. **"What if Redis goes down during a traffic spike?"**
   Financial submits, execution, approvals, `RETRY` execution, reviewer auth failures, and prod agent auth failures **fail closed (`503`)** so unsafe bursts cannot run unthrottled. Read-only diagnosis, reconciliation, and dashboard stay **open** so operators can still investigate `UNKNOWN` actions.
7. **"Why not microservices from day one?"**
   Premature microservices would split `ActionRequest`, `Approval`, `Execution`, `RecoveryDecision`, and `AuditEvent` across separate databases, forcing distributed transactions for problems solved cleanly with local PostgreSQL ACID + row locks. The modular boundaries make later extraction straightforward.
8. **"What if a provider doesn't support idempotency keys?"**
   Set `supports_retry_after_absent = False` and `supports_retry_after_failed = False` (as MVP does for Stripe). Every ambiguous call stays `UNKNOWN` and goes to lookup reconciliation or human escalation—never automatic retry.
9. **"How do you prevent a stale recovery decision from causing a second side effect?"**
   Three layers: (1) `reconciliation_absent`/`reconciled_failed` events are scoped to the specific reconciled attempt (`C-01`/`M-04`); (2) an `APPROVED` decision that spawns an ambiguous retry stays `APPROVED` and cannot be re-executed; (3) the partial unique index allows at most one active decision per execution.
10. **"Why does the dashboard use legacy/hybrid auth when the API requires OIDC in production?"**
    The backend OIDC/JWT/RBAC milestone (Step 7B) landed cleanly, while a browser BFF/PKCE flow (`oauth2-proxy` template is commented in `deploy/nginx/agentguard.conf`) was deferred. Rather than hiding this gap, `README.md` and `docs/architecture/` document it explicitly.
11. **"Is AgentGuard vulnerable to DNS rebinding?"**
    Potentially if an operator configures a hostname controlled by a malicious DNS server, because `app/core/url_security.py` validates structurally only—fetch-time DNS resolution / IP pinning is deferred. Practically, the risk is limited because all outbound URLs are operator-configured, not user-input-driven.
12. **"Is AgentGuard production-ready for real payments?"**
    **No**—not for unsupervised real-money traffic. `StripeRefundTestAdapter` is Test Mode only and hard-blocked in `APP_ENV=production`. It demonstrates production-oriented safety patterns, while live deployment needs a vetted production provider adapter, lookup-by-metadata reconciliation, OIDC/BFF dashboard login, WAL/PITR, and operational runbooks.

---

## 4. Five System Design Interview Exercises

### Exercise 1: Safe Payment / Refund Execution System
- **Existing in AgentGuard:** Caller + internal idempotency keys, Safety/Policy/Risk/Approval gates, 3-phase execution, subprocess hard-timeout isolation, `UNKNOWN` outcome state, independent `verify()` (`TARGET_MISMATCH`), `StripeRefundTestAdapter` (Test Mode only).
- **Proposed extension for live scale:** Outbox/CDC event streaming, provider webhook ingestion for `pending -> settled` refunds, Stripe list/metadata lookup for `external_reference = NULL`, circuit breakers per provider, and regional multi-AZ PostgreSQL.

```mermaid
flowchart LR
    A["Agent"] --> G["Gateway + Idempotency"]
    G --> P["Safety / Policy / Risk / Approval"]
    P --> E["3-Phase Execution + Subprocess Isolation"]
    E --> S["Payment Provider"]
    E --> V["Independent Verify + Reconcile Worker"]
```

### Exercise 2: Distributed Approval Workflow
- **Existing in AgentGuard:** `approvals` table with `uq_approvals_one_pending_per_action`, RBAC (`approval:decide`, `approval:expire`), worker `APPROVAL_EXPIRATION` job, canonical lock ordering preventing approve-vs-expire races.
- **Proposed extension:** Multi-step quorum approvals (e.g., 2-of-3 for > $10k), mandatory four-eyes separation (`L-03`), Slack/email notification webhooks, and SLA escalation timers.

### Exercise 3: Reliable Background Reconciliation Worker
- **Existing in AgentGuard:** `background_jobs` table (`SKIP LOCKED`), partial unique dedup key, `claim_generation` fencing, bounded `LeaseHeartbeat`, exponential backoff + jitter (`backoff.py`), `defer_job()`.
- **Proposed extension:** Dedicated queue partitioning per provider/priority, dead-letter replay CLI with operator audit sign-off, Prometheus lag/age SLO alerts, and atomic reclaim audit (`L-07`).

### Exercise 4: Tamper-Evident Audit System
- **Existing in AgentGuard:** Append-only `AuditRepository`, `correlation_id` indexing, allowlist DTO projection (`_ALLOWED_AUDIT_KEYS`), redaction pipeline.
- **Proposed extension:** PostgreSQL `BEFORE UPDATE OR DELETE` immutability triggers (`L-01`), cryptographic hash-chaining across sequential events, archival to immutable object storage (WORM/S3 Object Lock), and retention policies.

### Exercise 5: Multi-Agent, Multi-Organization Policy Engine
- **Existing in AgentGuard:** Single-tenant versioned `policies` (`name, version` unique), `agent_permissions` binding, GIN-indexed JSONB `rules`, default-deny `PolicyEvaluator`.
- **Proposed extension:** First-class `tenant_id` across all 12 tables with PostgreSQL Row-Level Security (RLS), hierarchical org → team → agent policy inheritance, shadow-mode policy simulation ("dry-run against historical actions"), and signed policy-bundle publishing.

---

## 5. Seven Debugging & Failure-Analysis Exercises

1. **`401` / `403` Auth Failure:** *Symptoms:* Sudden spike in `401` or `403` from agent/reviewer. *Inspect:* `gateway/dependencies.py`, `approvals/dependencies.py`, `AUTH_FAILURE_*` counters, `api_key_pepper`, `agent.status`, JWT `kid`/`roles`. *Cause:* Revoked/expired key, duplicate `Authorization` header, pepper mismatch, suspended agent, or missing RBAC role claim. *Fix:* Rotate key via `app/cli.py`, fix single header, check IdP claims. *Never:* Log raw keys or disable `verify_signature`.
2. **Duplicate Idempotency Key with Different Payload (`409`):** *Symptoms:* `IDEMPOTENCY_KEY_CONFLICT`. *Inspect:* `canonical_request_fingerprint()` / `action_matches_request()` in `app/modules/gateway/service.py`. *Cause:* Caller reused an old key after editing amount/reason/context. *Fix:* Keep payload immutable on retry or mint a new key for a genuinely new intent. *Never:* Overwrite the existing `action_requests` row.
3. **Provider Timeout After Side Effect:** *Symptoms:* `Attempt=TIMEOUT`, `Execution=UNKNOWN`, provider ledger shows refund. *Inspect:* `executions.external_reference`, `GET /executions/{id}/diagnosis`, `audit_events`. *Cause:* Lost response / `HardExecutionTimeout` post-commit. *Fix:* Reconcile known ref (Scenario B1) or escalate if `NULL` (Scenario B2). *Never:* Auto-retry or flip to `FAILED`.
4. **Redis Outage & Rate-Limit Behavior:** *Symptoms:* `503` on financial/approval/retry routes; `/ready` shows `redis: unavailable` while `database: ok`. *Inspect:* Redis container health, `redis_client.py`, `REDIS_PASSWORD` rotation, `limiter.py` warnings. *Cause:* Redis crash/network partition/auth mismatch. *Fix:* Restore Redis; continue read-only diagnosis/reconciliation. *Never:* Set `RATE_LIMIT_ENABLED=false` in `production`.
5. **Worker Lease Expiration / Crash:** *Symptoms:* `background_jobs` stuck `RUNNING` past `lease_expires_at` or `LEASE_EXPIRED` logs. *Inspect:* Worker container exit code/OOM, `LeaseHeartbeat.lease_lost`, `reclaim_expired_leases()`. *Cause:* Worker kill or call exceeding `worker_max_job_lifetime_seconds`. *Fix:* Restart worker and verify fencing held. *Never:* Manually mark `COMPLETED` without checking execution state.
6. **Unknown Refund Reference (`external_reference = NULL`):** *Symptoms:* `reconcile` returns `INDETERMINATE`, then `ESCALATED` with `lookup_count = 0`. *Inspect:* `executions.external_reference`, provider dashboard/ledger manually, `audit_events`. *Cause:* Hung `POST` before provider ID returned (Scenario B2). *Fix:* Operator confirms real provider status and documents resolution. *Never:* Guess/fabricate a refund ID or assume absence.
7. **Approval Expiration / Stale Recovery State:** *Symptoms:* `409` on execute after delay, or blocked creation of second recovery decision. *Inspect:* `approvals.expires_at`/`status`, `recovery_decisions` partial unique index (`PENDING`/`APPROVED`). *Cause:* Approval expired via `APPROVAL_EXPIRATION` job, or previous `APPROVED` retry stayed unresolved after `TIMEOUT`. *Fix:* Re-submit new governed action (for expired approval) or reconcile active attempt before deciding again. *Never:* Bypass partial unique index or reuse an unresolved `APPROVED` decision.

---

## 6. Resume Project Descriptions (Verified Facts Only)

### Concise (2–3 Bullets)
- **AgentGuard — AI Agent Safety, Verification & Recovery Middleware** | *Python 3.12, FastAPI, PostgreSQL 16, Redis 7, React/TypeScript, Docker, LangGraph*
  - Built deterministic middleware governing AI-agent tool calls with peppered HMAC API keys, OIDC/JWT + RBAC, default-deny versioned policies, 0–100 risk scoring, and human approvals across 7 FastAPI routers and 12 PostgreSQL tables.
  - Implemented three-phase execution with subprocess hard-timeout isolation, dual idempotency keys, fail-closed `UNKNOWN` handling, attempt-scoped failure diagnosis, and a PostgreSQL `SKIP LOCKED` reconciliation worker using `claim_generation` fencing.
  - Delivered a standalone Python SDK, LangGraph `ProtectedTool` wrapper, read-only React dashboard (12 sanitized APIs), Redis Lua rate limiting, OpenTelemetry redaction, and 708 passing backend tests (Test Mode Stripe adapter + local deterministic demo provider).

### Detailed (4–5 Bullets)
- **Architected** a FastAPI + SQLAlchemy 2.0 modular monolith (12 PostgreSQL tables, 5 Alembic migrations) separating synchronous governance (`SafetyEngine`, versioned default-deny `PolicyEvaluator`, 6-factor risk scorer, human approvals) from asynchronous recovery (`app/workers/`).
- **Engineered** crash-safe execution and recovery using three-phase locking, subprocess hard-timeout isolation, dual idempotency keys, fail-closed `UNKNOWN` state semantics, attempt-scoped reconciliation evidence, and `SKIP LOCKED` worker leasing with monotonic `claim_generation` fencing.
- **Hardened** API and egress security with peppered HMAC-SHA256/512 agent keys, mandatory `production` OIDC/JWT (`RS256`/`ES256`, RSA ≥ 2048, EC P-256, 128 KiB single-flight JWKS cache), 4-role RBAC, Redis 7 atomic Lua rate limiting (fail-closed on financial scopes), pure ASGI body/header middleware, structural outbound URL validation, and centralized secret/traceback redaction.
- **Integrated** external agents via a thin Python SDK (`agentguard-sdk`) and LangGraph `ProtectedTool` (secret-free graph state, zero local business callables) demonstrated across deterministic loopback Stripe-compatible Scenarios A, B1, and B2, plus a read-only React 18 / TypeScript observability dashboard.
- **Verified** with 81 backend test files (36 unit, 27 integration, 18 security; `708 passed, 1 skipped` opt-in live Stripe Test Mode), Ruff clean across 262 files, multi-stage non-root Docker images (`UID 10001`), and Mermaid architecture docs.

### One-Page Compact Description
> **AgentGuard** (*Python, FastAPI, PostgreSQL, Redis, React, TS, Docker, LangGraph*): Deterministic middleware protecting AI-agent tool execution via pre-execution safety/policy/risk/approval gates, subprocess-isolated 3-phase execution, dual idempotency keys, fail-closed `UNKNOWN` timeout handling, `SKIP LOCKED` reconciliation worker, OIDC/RBAC, Redis Lua rate limiting, SDK/LangGraph integration, and a read-only React dashboard (`708` passing tests; Test Mode Stripe adapter).

### Relevant Technical Skills
Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2.0 · Alembic · PostgreSQL 16 (JSONB, GIN, `SKIP LOCKED`, partial unique indexes) · Redis 7 (Lua scripts) · HTTPX · PyJWT / OIDC / JWKS / RBAC · OpenTelemetry · Prometheus · Docker / Docker Compose · Nginx · React 18 · TypeScript 5 · Vite 6 · LangGraph · Pytest · Ruff · Vitest

---

## 7. GitHub Portfolio Presentation Guidance

1. **First 60 seconds (recruiter view):** Root [README.md](../../README.md) header → 3 core principles → 6 live `1440×900` screenshots in `docs/images/` (clearly labeled synthetic demo data).
2. **Architecture depth (interviewer view):** [docs/architecture/README.md](../architecture/README.md) → `system-architecture.md`, `action-lifecycle.md`, `execution-and-recovery.md`, `security-architecture.md`, `deployment-architecture.md`.
3. **Best engineering judgment showcase:** [Week 8 Scenarios A, B1, B2](../week8-end-to-end-demo-guide.md) — specifically **B2** (unknown-reference hung `POST` escalating without guessing lookup IDs).
4. **Demo package & missing MP4:** Reference [docs/demo/README.md](../demo/README.md) honestly—explain that no `.mp4` was generated in the headless environment (`obs64`/`playwright` unavailable) and point to the verified 6:15 storyboard, narration script, and live screenshots.
5. **Credibility signal:** Explicitly call out what is *Test Mode*, *external prerequisite*, and *deferred*—senior interviewers respect honest boundaries far more than exaggerated "production-ready" claims.

---

## 8. Production Limitations & Status Separation

| Bucket | Items |
| --- | --- |
| **1. Implemented** | Gateway/HMAC auth, API OIDC/JWT + JWKS + RBAC, Safety/Policy/Risk/Approval engines, 3-phase isolated execution, outcome verification (`TARGET_MISMATCH`), diagnosis & recovery engine, `SKIP LOCKED` worker, Redis Lua rate limiting, ASGI body/header middleware, structural URL validation, centralized secret/traceback redaction, Python SDK, LangGraph wrapper, 12 dashboard APIs, read-only React dashboard, multi-stage non-root Dockerfiles. |
| **2. Demonstrated Locally / Test Mode** | `StripeRefundTestAdapter` (hard-blocked in `APP_ENV=production`), `MockExecutionAdapter` (`development`/`test` only), `examples/local_stripe_provider/`, `examples/langgraph_refund_agent/`, dashboard screenshots. |
| **3. External Infrastructure / Config** | OIDC IdP, TLS certificates, secrets management/rotation, WAL archiving for PITR, Prometheus & OTLP collectors, externally hosted frontend SPA / `oauth2-proxy`, explicit `OTEL_ALLOW_INSECURE_HTTP` if using internal HTTP collectors. |
| **4. Deferred Future Improvements** | Live production payment adapter, Stripe lookup-by-metadata for unknown refs, OIDC-only / BFF / PKCE dashboard login UI, fetch-time DNS/IP pinning, `L-01` (DB immutability triggers), `L-03` (multi-tenancy / four-eyes toggle), `L-05` (sensitivity aggregation / frontend redaction depth), `L-07` (worker backoff churn / atomic reclaim audit / scheduler `_last_run`), `L-08` (cancel-vs-reconcile race window / Stripe error token alignment), `I-01` (CORS/debug prod guards). |

---

## 9. Final Interview Preparation Checklist

- [ ] Deliver the 60-second pitch and 2-minute overview naturally without reading notes.
- [ ] Draw the 12-step action lifecycle (happy path + ambiguous timeout path) from memory.
- [ ] Explain why `ExecutionState` has `UNKNOWN` (and no `TIMEOUT`) while `ExecutionAttemptStatus` has `TIMEOUT`.
- [ ] Walk through dual idempotency keys (`action_requests` vs. `executions`) and `409` conflict handling.
- [ ] Explain `SKIP LOCKED` + `claim_generation` fencing + bounded `LeaseHeartbeat`.
- [ ] Defend modular monolith vs. microservices and PostgreSQL vs. Redis roles.
- [ ] Explain security boundaries (HMAC + pepper, OIDC/JWKS single-flight, fail-closed financial rate limits, `url_security.py` vs. deferred DNS pinning, `redaction.py`).
- [ ] Walk through Week 8 Scenarios A, B1, and B2 including exact provider call/side-effect counts (`1`, `1`, `1` — zero blind retries).
- [ ] State production limitations and deferred items clearly and confidently.

---

## 10. Final Glossary

- **AgentGuard:** Deterministic safety, execution-verification, and recovery middleware for AI agents.
- **Authoritative Absence:** Provider guarantee that "not found" proves zero side effect (`False` for Stripe).
- **Canonical Lock Ordering:** `ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`.
- **`claim_generation`:** Monotonic worker fencing token preventing stale overwrites.
- **Fail Closed / Fail Open:** Return `503` vs. permit requests when Redis is unavailable.
- **Hard Execution Timeout:** Subprocess termination deadline protecting threads from hung provider calls.
- **JWKS:** JSON Web Key Set used to verify OIDC JWT signatures.
- **Partial Unique Index:** Conditional `UNIQUE` index (e.g., one active `PENDING`/`APPROVED` decision per execution).
- **Pepper:** Server-side secret mixed into HMAC API key hashes outside the database.
- **`POTENTIALLY_EXECUTED`:** Diagnosis certainty signaling an ambiguous call may have committed.
- **`SKIP LOCKED`:** PostgreSQL clause for contention-free concurrent worker job claims.
- **`TARGET_MISMATCH`:** Verification code when a refund references the wrong `payment_intent_id`/`charge_id`.
- **`UNKNOWN`:** Fail-closed logical execution state distinct from zero-side-effect `FAILED`.

---

## Related Documentation

- [Project README](../../README.md)
- [Step 9G-1: Architecture Interview Guide](README.md)
- [Step 9G-2: Backend, FastAPI, SDK & Integration Guide](backend-and-sdk.md)
- [Step 9G-3: Database Design, PostgreSQL & Redis Guide](database-and-redis.md)
- [Step 9G-4: AI Agents, LangGraph & Middleware Guide](ai-agents-and-langgraph.md)
- [Step 9G-5: Distributed Systems & Recovery Guide](distributed-systems-and-recovery.md)
- [Step 9G-6: Security, Testing & Production Engineering Guide](security-testing-and-production.md)
- [Architecture Documentation Index](../architecture/README.md)
- [Demo Video Storyboard & Portfolio Package](../demo/README.md)
- [Week 8 End-to-End Demo Guide](../week8-end-to-end-demo-guide.md)
