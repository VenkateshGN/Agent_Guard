# AgentGuard — Project Architecture & Interview Preparation Guide

A source-verified technical reference for explaining **AgentGuard** in engineering interviews, architecture reviews, and portfolio walkthroughs (baseline: `week9-security-hardening`, commit `2a53953`).

> **Core Positioning:** *"Is this specific action safe to run, and if it fails midway, what actually happened and what should we do next?"*
>
> AgentGuard is **deterministic safety, execution-verification, and intelligent-recovery middleware** for AI agents. It is **not** a chatbot, LLM, agent orchestration framework, or workflow builder, and it is **not** approved for unsupervised real-money production transactions.

---

## Interview Guide Contents

| Guide | Focus |
| --- | --- |
| [Backend, FastAPI, SDK & LangGraph](backend-and-sdk.md) | FastAPI architecture, Pydantic validation, SQLAlchemy service layers, Python SDK, and LangGraph integration. |
| [Database Design, PostgreSQL & Redis](database-and-redis.md) | All 12 ORM tables, constraints, indexes, transactions, row locks, worker leases, and Redis rate limiting. |
| [AI Agents, LangGraph & Middleware](ai-agents-and-langgraph.md) | Agent trust boundaries, credential isolation, LangGraph refund example, and why middleware replaces direct tool access. |
| [Distributed Systems & Recovery](distributed-systems-and-recovery.md) | Idempotency separation, `UNKNOWN` vs. `FAILED`, subprocess timeouts, verification, diagnosis, reconciliation, and retries. |
| [Security, Testing & Production Engineering](security-testing-and-production.md) | Auth, OIDC/JWKS, RBAC, API hardening, redaction, outbound URL validation, observability, Docker, and test strategy. |
| [Mock Interview, System Design, Resume & Portfolio](mock-interview-and-resume.md) | Spoken pitches, mock Q&A, whiteboard design prompts, resume bullets, and portfolio walkthrough guidance. |

---

## 1. Concise 2-Minute Spoken Explanation (Recruiter / Screening)

> "I built **AgentGuard**, a middleware control plane that makes AI-agent tool execution safer and more reliable.
>
> When AI agents call real business APIs—like issuing refunds or modifying accounts—there are two big failure modes: executing an unsafe action that breaks policy, and **blindly retrying** a timed-out request when the provider already performed the side effect.
>
> AgentGuard sits between an existing agent—such as a LangGraph workflow using my Python SDK—and sensitive external tools. It operates on three principles: **Validate Before Execution**, **Verify After Execution**, and **Recover Intelligently**.
>
> Before any external call runs, deterministic engines evaluate payload safety, versioned default-deny policies, a 0–100 risk score, and human approval when required. Approved calls run inside a three-phase execution controller that releases database locks before calling the provider inside a subprocess with a hard timeout. Afterward, an independent verification step checks downstream state. If a call times out or loses its response, AgentGuard deliberately records the outcome as **`UNKNOWN`**—never `FAILED`—diagnoses the failure from structured evidence, reconciles via a durable PostgreSQL background worker, and escalates when it cannot prove what happened.
>
> It's built as a modular monolith in Python 3.12, FastAPI, PostgreSQL 16, and Redis 7, with a React + TypeScript observability dashboard, OIDC/JWT and RBAC on the backend, OpenTelemetry tracing, Prometheus metrics, and over 700 automated backend tests. Everything currently uses synthetic data and a Test Mode Stripe adapter that is hard-blocked in production—I'm explicit about what's implemented versus what remains deferred."

---

## 2. Detailed 5-Minute Architecture Explanation (Technical / System Design)

1. **Context & Trust Boundary (~45s):**
   External agents (e.g., `examples/langgraph_refund_agent/` via `sdk/python/agentguard/` and `integrations/langgraph/`) are **untrusted callers**. They never receive provider credentials (`STRIPE_TEST_API_KEY`), database URLs, or reviewer keys. They authenticate with peppered HMAC-SHA256/512 bearer tokens (`ag_{env}_{prefix}.{secret}`) verified in constant time via `hmac.compare_digest()`.

2. **Ingress, Auth & Rate Limiting (~45s):**
   Requests enter FastAPI (`app/main.py`) wrapped in pure ASGI `SecurityHeadersMiddleware` and `RequestBodySizeLimitMiddleware` (1 MiB default, returning `413` before JSON parsing). Human/operator routes enforce `REVIEWER_AUTH_MODE` (`oidc` mandatory in `production`) using `OIDCVerifier` (`RS256`/`ES256`, RSA ≥ 2048, EC `SECP256R1`, `typ` allowlist `{missing, JWT, at+jwt}`, single-flight 128 KiB-bounded JWKS cache) and 4-role RBAC (`viewer`, `reviewer`, `operator`, `admin`). Redis 7 enforces distributed fixed-window Lua rate limits—**failing closed (`503`)** on financial namespaces, execution, approvals, `RETRY` execution, and reviewer auth failures, while **failing open** on read-only diagnosis, reconciliation, and dashboard endpoints so incident investigation stays online.

3. **Pre-Execution Governance (~45s):**
   Submissions pass through deterministic modules:
   - `SafetyEngine` (`app/modules/safety/`): schema bounds, JSON depth (`MAX_JSON_DEPTH = 32`), and credential/secret detection.
   - `PolicyEvaluator` (`app/modules/policy/`): immutable versioned policies with default-deny semantics and explicit `ALLOW` / `DENY` / `REQUIRE_APPROVAL` rules.
   - `assess_risk()` (`app/modules/risk/scorer.py`): 0–100 score using 6 configurable weights summing to 100 (`sensitivity: 25`, `financial: 30`, `reversibility: 15`, `target_criticality: 10`, `policy_posture: 10`, `context_completeness: 10`) mapped to `LOW` / `MEDIUM` (25) / `HIGH` (50) / `CRITICAL` (80).
   - `ApprovalService` (`app/modules/approvals/`): pauses sensitive or high-risk actions in `AWAITING_APPROVAL` until an authorized reviewer approves/rejects (or the worker expires overdue approvals).

4. **Three-Phase Isolated Execution & Verification (~60s):**
   `ExecutionService` (`app/modules/execution/service.py`) uses canonical row-lock ordering (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) across three phases:
   - **Phase 1 (DB tx):** Commits `Execution = EXECUTING` and `ExecutionAttempt = STARTED`.
   - **Phase 2 (no DB lock):** Runs non-mock adapters inside `SubprocessExecutionRunner` (`app/modules/execution/isolation/`) over compact UTF-8 JSON IPC with a hard timeout (`execution_timeout_seconds = 10.0` default, per-adapter overrides supported) and `follow_redirects=False`. Sends AgentGuard's own internal `executions.idempotency_key` (`ag_exec_...`).
   - **Phase 3 (DB tx):** Atomically persists final attempt/execution/action state and append-only audit event.
   - **Verification (`verification.py` + `expected_state.py`):** Compares actual provider state against internally derived expected state (`amount`, `currency`, optional `order_id`, and refund `payment_intent_id`/`charge_id` target checks via `TARGET_MISMATCH`).

5. **Diagnosis, Recovery & Durable Worker (~60s):**
   When an attempt ends `FAILED`, `TIMEOUT`, or `UNKNOWN` (or `StaleAttemptDetector` sweeps a hung `STARTED` attempt), `FailureClassifier` (`app/modules/diagnosis/classifier.py`) produces an evidence-based `FailureCategory` and `FailureCertainty` (`CONFIRMED_NO_SIDE_EFFECT`, `POTENTIALLY_EXECUTED`, `CONFIRMED_EXECUTED_INCONSISTENT`, `INSUFFICIENT_EVIDENCE`). `RecoveryPolicyEvaluator` gates eligibility across 6 `RecoveryAction` strategies (`RETRY`, `RECONCILE`, `COMPENSATE`, `WAIT`, `ESCALATE`, `NO_ACTION`). A partial unique index allows at most one active `RecoveryDecision` (`PENDING` or `APPROVED`) per execution. The PostgreSQL-backed worker (`app/workers/`) claims jobs with `SKIP LOCKED`, monotonic `claim_generation` fencing, and bounded `LeaseHeartbeat` (`worker_max_job_lifetime_seconds`)—running only 5 allowlisted job types and never calling `adapter.execute()`.

6. **Observability, Security Hardening & Honesty (~45s):**
   All state transitions write append-only `audit_events`. The read-only React dashboard consumes 12 allowlist-projected `/api/v1/dashboard/*` endpoints (never returning raw payloads or internal idempotency keys). Structural outbound URL validation (`app/core/url_security.py`), bounded streaming HTTP reads (128 KiB JWKS / 256 KiB Stripe), `SecretStr` config fields including `redis_url`, centralized redaction (`app/core/redaction.py`), `RedactingTextFormatter`, and public-API OpenTelemetry `RedactingSpanExporter` protect secrets across logs, traces, and errors.

---

## 3. Complete 12-Step Action Lifecycle

| Step | Stage | Module / Entry Point | Key Behavior |
| :---: | --- | --- | --- |
| 1 | **Agent Integration** | `sdk/python/agentguard/`, `integrations/langgraph/` | External agent submits intent via SDK; never holds provider credentials. |
| 2 | **Authentication** | `app/modules/gateway/dependencies.py` | Peppered HMAC-SHA256/512 verification + constant-time compare + Redis rate limiting. |
| 3 | **Action Submission** | `POST /api/v1/actions` | Validates body size (1 MiB), JSON depth (32), caller `Idempotency-Key`; persists `ActionRequest = RECEIVED`. |
| 4 | **Safety & Policy Evaluation** | `app/modules/safety/`, `app/modules/policy/` | Detects secret-bearing payloads and matches immutable versioned policies (default-deny). |
| 5 | **Risk Assessment** | `app/modules/risk/scorer.py` | Computes deterministic 0–100 score (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`). |
| 6 | **Human Approval** | `app/modules/approvals/` | Required on `REQUIRE_APPROVAL` or risk ≥ threshold (`AWAITING_APPROVAL` → `APPROVED`/`REJECTED`/`EXPIRED`). |
| 7 | **Execution** | `app/modules/execution/service.py` + `isolation/` | Three-phase commit → subprocess call with internal `executions.idempotency_key` → commit outcome. |
| 8 | **Outcome Verification** | `app/modules/execution/verification.py` | Queries provider independently against `expected_state.py`; stamps `verified_at` only on `VERIFIED`. |
| 9 | **Failure Diagnosis** | `app/modules/diagnosis/classifier.py` | Read-only classification (`FailureCategory`, `FailureCertainty`, redacted evidence). |
| 10 | **Recovery Decision** | `app/modules/recovery/` | `RecoveryPolicyEvaluator` + `RecoveryDecisionService` enforce attempt-scoped evidence and caps. |
| 11 | **Background Reconciliation** | `app/workers/` + `reconciliation.py` | Durable `SKIP LOCKED` jobs look up known references, enforce backoff, or escalate at `reconciliation_max_attempts`. |
| 12 | **Audit & Dashboard** | `app/modules/audit/`, `app/modules/dashboard/`, `frontend/` | Append-only `audit_events` + 12 sanitized read-only APIs + React observability timeline. |

---

## 4. Architectural Decisions

### Why Middleware Instead of Another Agent Framework or Chatbot?
- **Separation of concerns:** Orchestration frameworks (LangGraph, n8n, custom Python loops) optimize for reasoning, planning, and tool routing. They are **not** security boundaries.
- **Drop-in governance:** Keeping AgentGuard as HTTP middleware means teams keep their existing agent stack and wrap only sensitive side-effecting tools (refunds, payouts, account updates).
- **Zero LLM authority:** Prompt injection or hallucinated reasoning inside the agent cannot alter policy rules, raise refund caps, bypass approval, or authorize a blind retry.

### Why a Modular Monolith?
- **Transactional integrity:** Safety, approval, execution, attempt, recovery, and audit writes share **one PostgreSQL 16 database** with ACID transactions and canonical row-lock ordering (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`). Splitting into microservices prematurely would replace simple local ACID guarantees with distributed sagas.
- **Single source of truth for adapters:** Both the API process and worker process instantiate `build_adapter_registry(get_settings())` from the same codebase, eliminating drift.
- **Clear extraction seams:** Modules under `app/modules/` communicate through clean service/repository boundaries, so high-volume components (e.g., worker pool or verification service) can scale horizontally today (multiple containers sharing PostgreSQL + Redis) or be extracted later if justified.

---

## 5. Key Technical Interview Q&A

### 1. Why is AgentGuard necessary alongside LangGraph?
LangGraph orchestrates multi-step agent state and tool calls inside the agent runtime. If a LangGraph node holds a Stripe API key directly, a prompt injection, bug, or retry loop can execute unauthorized or duplicate financial actions. AgentGuard isolates provider credentials behind a deterministic API boundary enforcing policy, risk, human approval, subprocess hard timeouts, outcome verification, and audit logging.

### 2. How does idempotency work?
AgentGuard maintains **two separate idempotency keys**:
- **Caller key (`action_requests.idempotency_key`):** Sent by the external agent on `POST /api/v1/actions` to deduplicate retries or graph resumptions and detect conflicting payloads (`409`).
- **Internal execution key (`executions.idempotency_key`, `ag_exec_...`):** Generated once by AgentGuard per logical `Execution`, forwarded to idempotency-capable providers as `Idempotency-Key`, and **never** exposed in API, diagnosis, or dashboard responses. Multiple attempts under one logical execution reuse the same internal key.

### 3. Why can a timeout produce `UNKNOWN` rather than `FAILED`?
A network timeout, dropped connection, or subprocess hard-kill happens *between* sending the request and receiving the response. The provider may already have committed the refund. Treating a timeout as `FAILED` invites an immediate retry that double-charges or double-refunds. Therefore, `ExecutionState` intentionally has **no** `TIMEOUT` value: `ExecutionAttempt.status` records `TIMEOUT`, while `Execution.status` becomes **`UNKNOWN`** (`completed_at = NULL`, `ActionRequest.status = EXECUTING`) until reconciliation proves what happened.

### 4. How does AgentGuard avoid blind retries?
1. `AdapterResult.retryable` is ignored completely—adapters cannot self-authorize retries.
2. `RECOVERY` requires either authoritative confirmation of zero side effect (`FAILED` + `supports_retry_after_failed = True`) **or** attempt-scoped authoritative `ABSENT` reconciliation (`supports_authoritative_absence = True` + `supports_retry_after_absent = True`).
3. Stale reconciliation events from an earlier attempt cannot authorize a retry after a newer ambiguous attempt (`C-01` / `M-04` fixes).
4. `recovery_max_retry_attempts` (default `3`, including attempt #1) caps total provider attempts.
5. An `APPROVED` `RecoveryDecision` that spawns an ambiguous retry attempt stays `APPROVED` and cannot be reused to spawn another attempt.

### 5. What happens if the provider performs a refund but its response is lost?
If AgentGuard already received/persisted the provider reference (Scenario B1), `ExecutionAttempt #1` is recorded as immutable `TIMEOUT`, `Execution` stays `UNKNOWN`, diagnosis returns `NETWORK_TIMEOUT` / `POTENTIALLY_EXECUTED`, and recovery selects `RECONCILE`. The background worker calls `GET /v1/refunds/{external_reference}`, confirms `succeeded`, marks `Execution = SUCCEEDED`, completes the linked recovery decision, and independent `verify()` confirms downstream state (`VERIFIED`)—all with **`1` refund side effect and `0` blind retries**.

### 6. What happens if the provider reference is never persisted?
In Scenario B2 (`hang_after_create` before returning an ID), `SubprocessExecutionRunner` kills the child process at the hard deadline, persisting `Execution = UNKNOWN` and `external_reference = NULL`. Because `StripeRefundTestAdapter` sets `supports_authoritative_absence = False`, AgentGuard **never** fabricates a lookup ID or treats absence as safe-to-retry. Reconciliation returns `INDETERMINATE`, enforces `reconciliation_backoff_seconds` (default `30s`), and transitions both `Execution` and `ActionRequest` to **`ESCALATED`** after `reconciliation_max_attempts` (default `3`) for human operator review.

### 7. Why is PostgreSQL used?
PostgreSQL 16 is the **sole persistent source of truth** (12 tables, Alembic head `d7f2a9c4b1e8`). It provides:
- ACID transactions for atomic state transitions + append-only `audit_events`.
- Strong row-level locking (`SELECT ... FOR UPDATE`) and canonical lock ordering to eliminate race conditions (e.g., cancel-vs-execute).
- Partial unique indexes (e.g., at most one active `PENDING`/`APPROVED` `RecoveryDecision` per execution and deduplicated active `background_jobs`).
- Native `FOR UPDATE SKIP LOCKED` queuing for the durable background worker without adding a separate broker like RabbitMQ or Kafka.

### 8. What is Redis used for?
Redis 7 is used **strictly for distributed fixed-window rate limiting** via an atomic Lua script (`app/core/rate_limit/`). It holds hashed identity counters only—never source-of-truth business records, approvals, executions, or audit logs. That is why `/ready` treats Redis as advisory (PostgreSQL is the readiness gate) while side-effecting rate-limit scopes fail closed (`503`) if Redis goes down.

### 9. Why are human approvals necessary?
Deterministic policies catch known rules, and risk scores quantify impact, but some actions remain high-consequence or ambiguous (e.g., large refunds, `REQUIRE_APPROVAL` policies, `HIGH`/`CRITICAL` risk scores, or escalated `UNKNOWN` executions). Human approval inserts an accountable, expiring, RBAC-protected checkpoint before money moves or an escalated issue is resolved.

### 10. What are the current production limitations?
- **No live production payment adapter:** `StripeRefundTestAdapter` rejects live keys (`sk_live_`/`rk_live_`) and is hard-blocked when `APP_ENV=production`. AgentGuard is **not** approved for unsupervised real-money transactions.
- **No authoritative absence on Stripe:** Unknown-reference timeouts require manual operator reconciliation against Stripe until lookup-by-metadata/list is implemented.
- **Dashboard authentication:** The React UI currently supports `legacy_shared_key` / `hybrid` headers only; OIDC-only login and BFF/PKCE are not yet implemented, and `docker-compose.prod.yml` does not include a frontend or `oauth2-proxy` container.
- **Structural URL checks only:** `app/core/url_security.py` does not perform fetch-time DNS resolution / IP pinning.
- **Deferred hardening & features:** Multi-tenancy & optional four-eyes enforcement (`L-03`), DB-level immutability triggers (`L-01`), sensitivity aggregation / frontend redaction depth (`L-05`), worker backoff churn cleanup (`L-07`), cancel-vs-reconcile lock tightening (`L-08`), and CORS/debug prod guards (`I-01`).

---

## 6. Implemented vs. Test-Only vs. Deferred Capabilities

| Category | Capabilities |
| --- | --- |
| **Implemented** | Agent Gateway & HMAC auth, OIDC/JWT + JWKS cache + RBAC (API), Safety/Policy/Risk/Approval engines, 3-phase Execution Controller, subprocess hard-timeout isolation, Outcome Verification (`expected_state.py`), Failure Diagnosis Engine, Recovery Policy Evaluator & `RecoveryDecisionService`, PostgreSQL `SKIP LOCKED` worker, Redis Lua rate limiting, OpenTelemetry/Prometheus, outbound URL validation, secret/traceback redaction, Python SDK, LangGraph integration, 12 dashboard APIs, read-only React dashboard. |
| **Test Mode / Demo Only** | `StripeRefundTestAdapter` (non-prod Test Mode only), `MockExecutionAdapter` (`development`/`test` only), `examples/local_stripe_provider/` (standalone loopback mock), `examples/langgraph_refund_agent/`. |
| **Deferred / Not Implemented** | Live production payment adapter, Stripe lookup-by-metadata for unknown refs, dashboard OIDC-only / BFF / PKCE UI, frontend/oauth2-proxy Compose service, fetch-time DNS/IP pinning, `L-01`, `L-03`, `L-05`, `L-07`, `L-08`, `I-01`. |

---

## 7. Technical Glossary

- **Authoritative Absence (`supports_authoritative_absence`):** Adapter guarantee that a "not found" reconciliation lookup truly proves no side effect occurred (`False` for Stripe; `True` for `MockExecutionAdapter`).
- **Canonical Lock Ordering:** Fixed DB row-lock sequence (`ActionRequest -> Approval -> Execution -> ExecutionAttempt -> RecoveryDecision`) preventing deadlocks during concurrent approval, cancellation, execution, and reconciliation.
- **`claim_generation` Fencing:** Monotonic integer incremented every time a worker claims or reclaims a job; conditional `UPDATE ... WHERE claim_generation = :gen` stops stale workers from overwriting reclaimed jobs.
- **`ExecutionAttempt` vs. `Execution`:** One logical `Execution` maps to an agent action; it may contain multiple immutable `ExecutionAttempt` rows (attempt #1, #2, …). Overview charts never double-count retries as separate executions.
- **Fail-Closed vs. Fail-Open (Rate Limiting):** Fail-closed returns `503` when Redis is unreachable (used for financial, execution, approval, retry, and reviewer auth-failure scopes). Fail-open permits read-only/investigation paths (`reconciliation`, `diagnosis`, `dashboard`).
- **Hard Execution Timeout Isolation:** Running external adapters in a separate subprocess (`SubprocessExecutionRunner`) killed at a strict deadline so hung network/SDK calls cannot wedge API/worker threads.
- **Peppered HMAC API Key:** Agent keys are stored as `HMAC(api_key_pepper, secret)` so a raw database dump alone cannot verify or recover keys.
- **`POTENTIALLY_EXECUTED`:** `FailureCertainty` classification warning that a provider request may have committed a side effect despite failing to return a confirmed response.
- **`SKIP LOCKED`:** PostgreSQL clause allowing multiple worker instances to claim distinct due jobs concurrently without blocking each other.
- **`TARGET_MISMATCH`:** `VerificationReasonCode` emitted when a returned Stripe refund belongs to a different `payment_intent_id` or `charge_id` than requested.
- **`UNKNOWN` State:** Fail-closed logical `ExecutionState` indicating uncertain external side effects (`completed_at = NULL`, `ActionRequest.status = EXECUTING`). Distinct from `FAILED` (authoritative zero side effect).

---

## 8. Related Documentation

- [Project README](../../README.md) — overview, screenshots, tech stack, and Quick Start
- [Architecture Documentation Index](../architecture/README.md) — all 5 Mermaid architecture docs
- [System Architecture](../architecture/system-architecture.md)
- [Action Lifecycle Sequence](../architecture/action-lifecycle.md)
- [Execution & Recovery State Machines](../architecture/execution-and-recovery.md)
- [Security Architecture](../architecture/security-architecture.md)
- [Deployment Architecture](../architecture/deployment-architecture.md)
- [Week 8 End-to-End Demo Guide](../week8-end-to-end-demo-guide.md)
- [Demo Video Storyboard & Portfolio Package](../demo/README.md)
