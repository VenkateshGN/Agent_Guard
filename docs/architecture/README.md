# AgentGuard Architecture Documentation

This directory documents the **actual implemented architecture** of AgentGuard (updated for Week 12 RC1 — base `94950ce`). Every diagram reflects real modules, enums, middleware, Compose services, and trust boundaries in the repository.

## Document Index

| Document | Primary Diagram | What It Covers |
| --- | --- | --- |
| [agentguard-system-overview.md](agentguard-system-overview.md) | Developer System Map (`flowchart`) | Concise end-to-end overview, PostgreSQL vs. Redis responsibilities, and implemented vs. planned capabilities. |
| [system-architecture.md](system-architecture.md) | High-Level System Architecture (`flowchart`) | External agents, SDK/LangGraph, FastAPI modular monolith, governance engines, isolated execution, background worker, PostgreSQL/Redis, dashboard, observability, and sync vs. async separation. |
| [action-lifecycle.md](action-lifecycle.md) | Action Lifecycle (`sequenceDiagram`) | End-to-end flow from agent submission through safety/policy/risk, approval, execution, verification, diagnosis, recovery, background reconciliation, and audit/dashboard visibility (happy path + ambiguous timeout path). |
| [failure-reconciliation.md](failure-reconciliation.md) | Failure Reconciliation Flow (`flowchart`) | `UNKNOWN` handling, `FailureDiagnosisService`, authoritative `ABSENT` vs. `INDETERMINATE`, and worker lease/fencing guarantees. |
| [execution-and-recovery.md](execution-and-recovery.md) | Execution, Attempt & Recovery State Diagrams (`stateDiagram-v2`) | Actual states and transitions for `ExecutionState`, `ExecutionAttemptStatus`, `RecoveryDecisionStatus`, and `BackgroundJobStatus`, plus adapter capability differences. |
| [security-architecture.md](security-architecture.md) | Security Controls & Trust Boundaries (`flowchart`) | Agent HMAC keys, reviewer auth modes, OIDC/JWT + JWKS checks, RBAC, policy engine, Redis rate limiting, body limits, outbound URL validation, secret redaction, and dev/test vs. production differences. |
| [deployment-architecture.md](deployment-architecture.md) | Production Deployment Topology (`flowchart`) | Actual `docker-compose.prod.yml` services, `edge` vs. `internal` Docker networks, Nginx reverse proxy, volumes, health/readiness/metrics endpoints, external dependencies, and contrast with dev `docker-compose.yml`. |

## Implementation Status & Honesty Matrix

| Capability | Status | Notes |
| --- | --- | --- |
| Deterministic safety, policy, risk, approval, execution, verification, diagnosis & recovery engines | **Implemented** | Modular monolith under `app/modules/`; zero LLM calls make security or authorization decisions. |
| Subprocess hard-timeout execution isolation | **Implemented** | `app/modules/execution/isolation/` isolates non-mock adapters (`StripeRefundTestAdapter`). |
| Durable PostgreSQL background worker & scheduler | **Implemented** | `app/workers/` with `SKIP LOCKED` leasing, `claim_generation` fencing, and bounded `LeaseHeartbeat`. |
| Redis 7 distributed fixed-window rate limiting | **Implemented** | Lua atomic script in `app/core/rate_limit/`; production enforces `RATE_LIMIT_ENABLED=true`. |
| OIDC/JWT validation, JWKS caching & RBAC | **Implemented (API)** | Required in `APP_ENV=production` (`REVIEWER_AUTH_MODE=oidc`). |
| Structural outbound URL validation & secret redaction | **Implemented (Phase 3C)** | `app/core/url_security.py`, `app/core/redaction.py`, `SecretStr` `redis_url`, `RedactingTextFormatter`. |
| `StripeRefundTestAdapter` | **Test Mode Only** | Hard-rejects live keys (`sk_live_`/`rk_live_`) and is prohibited when `APP_ENV=production`. |
| `MockExecutionAdapter` | **Dev / Test Only** | Excluded from `staging` and `production` by `build_adapter_registry()`. |
| `examples/local_stripe_provider/` | **Demo / Test Only** | Standalone loopback provider for deterministic Scenarios A / B1 / B2; not part of production. |
| React + TypeScript dashboard (`frontend/`) | **Implemented (Legacy/Hybrid Auth UI)** | Read-only observability UI. Login currently supports `legacy_shared_key` / `hybrid` headers only; OIDC-only login and BFF/PKCE are **not** yet implemented. |
| Live production payment provider adapter | **Not Implemented** | AgentGuard is **not** approved for unsupervised real-money transactions. |
| Authoritative absence lookup for Stripe | **Not Supported by Provider** | Unknown-reference Stripe timeouts stay `INDETERMINATE` and escalate rather than blind-retrying. |
| Fetch-time DNS resolution / IP pinning | **Deferred** | Outbound URL validation is structural (config-driven URLs only); no DNS-rebinding pinning exists. |
| Deferred hardening items | **Deferred** | `L-01` (DB immutability triggers), `L-03` (multi-tenancy / four-eyes toggle), `L-05` (sensitivity aggregation / frontend redaction depth), `L-07` (worker backoff churn / atomic reclaim audit / scheduler `_last_run`), `L-08` (cancel-vs-reconcile race window / Stripe error token mapping), `I-01` (CORS/debug guards). |

## Related Documentation

- [Week 8 End-to-End Demo Architecture](../week8-end-to-end-demo-architecture.md)
- [Week 8 Windows PowerShell Demo Guide](../week8-end-to-end-demo-guide.md)
- [Production Deployment Guide](../production-deployment-guide.md)
- [Week 3 Safety, Policy, Risk & Approvals](../week3-architecture.md)
- [Week 4 Execution, Verification & Crash Recovery](../week4-execution-architecture.md)
