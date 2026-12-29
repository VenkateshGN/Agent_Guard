# AgentGuard — Public Release Plan (`v0.1.0-rc.1`)

- **Branch:** `week12-public-release`
- **Verified RC1 baseline commit:** `94950cec094c291ebac704f522c031707c8f33b2` (`94950ce`)
- **Current readiness:** **`RC1-READY` — NOT `PRODUCTION-READY`**
- **License:** Apache License 2.0 (`Copyright 2026 Venkatesha G N`)

## 1. RC1 Status and Release Scope

RC1 delivers the complete, verified AgentGuard v0.1 middleware platform for local demos, technical evaluation, and internal staging deployments:
- Authenticated agent gateway (`POST /api/v1/actions`) with HMAC-SHA256/512 API keys and caller/internal idempotency separation.
- Deterministic Safety → Policy (immutable, default-deny) → Risk (0–100) evaluation and human approval workflow.
- Three-phase Execution Controller with subprocess hard-timeout isolation (`MockExecutionAdapter` for dev/test; `StripeRefundTestAdapter` for Test Mode only).
- Post-execution outcome verification, closed-taxonomy failure diagnosis, reconciliation, and governed recovery decisions.
- Durable PostgreSQL 16 `SKIP LOCKED` background worker with `claim_generation` fencing and bounded Bearer-protected Prometheus metrics (`:9101/metrics`).
- Redis 7 atomic Lua fixed-window rate limiting with ACL secret-file support.
- Read-only React 18 + TypeScript dashboard, standalone Python SDK (`agentguard-sdk`), and LangGraph integration (`integrations/langgraph/`).
- Five-service hardened Compose stack (`postgres`, `redis`, `api`, `worker`, `nginx`).

Out of scope for `v0.1.0-rc.1`: unsupervised real-money transactions, live payment adapters, browser OIDC/BFF login UI, multi-tenancy, Kubernetes manifests, and automated CVE/SBOM scanning.

## 2. Proposed Version & Semantic Versioning Rationale

- **Proposed pre-release identifier:** `v0.1.0-rc.1` *(not yet tagged — requires owner approval)*
- **Rationale:** Matches `pyproject.toml` (`version = "0.1.0"`), `sdk/python/pyproject.toml` (`0.1.0`), `integrations/langgraph/pyproject.toml` (`0.1.0`), and `frontend/package.json` (`0.1.0`). Under SemVer `0.y.z`, AgentGuard remains pre-`1.0` until production infrastructure gates and live payment-provider certification are complete. Breaking API/SDK changes during `0.x` will be documented in release notes; patch releases (`0.1.x`) carry bug and security fixes only.

## 3. Release Readiness Criteria

| Gate | Status | Evidence |
|---|---|---|
| Clean-checkout reproducibility (`uv sync --locked`, `npm ci`) | Passed | [RC1_TEST_EVIDENCE.md](RC1_TEST_EVIDENCE.md) §1 |
| Empty PG 16 migrations + idempotency + Redis 7 ACL secrecy | Passed | [RC1_TEST_EVIDENCE.md](RC1_TEST_EVIDENCE.md) §2 |
| 5-service hardened Compose deployment & Nginx TLS checks | Passed | [RC1_TEST_EVIDENCE.md](RC1_TEST_EVIDENCE.md) §3 |
| Full backend suite (`791 passed, 1 skipped, 1 warning`) | Passed | [RC1_TEST_EVIDENCE.md](RC1_TEST_EVIDENCE.md) §1 |
| Frontend checks (`typecheck`, `lint`, `23/23` Vitest, `build`, live browser) | Passed | [RC1_TEST_EVIDENCE.md](RC1_TEST_EVIDENCE.md) §1, §4 |
| Financial safety scenarios A–H (no blind retries/duplicates) | Passed | [RC1_ACCEPTANCE_REPORT.md](RC1_ACCEPTANCE_REPORT.md) §3 |
| Release documentation & examples reviewed | In progress (`week12-public-release`) | This document & `docs/QUICKSTART.md` |

## 4. Supported Deployment Model

- **Local development & demos:** `docker-compose.yml` (PostgreSQL 16 + Redis 7 + optional `worker` profile) plus local `uvicorn` API and Vite dev server. See [docs/QUICKSTART.md](../QUICKSTART.md).
- **Internal staging / self-hosted evaluation:** `docker-compose.prod.yml` (`postgres`, `redis`, `api`, `worker`, `nginx`) with external OIDC IdP, real TLS certs, and external Redis ACL secret files. See [docs/production-deployment-guide.md](../production-deployment-guide.md).
- **Not supported in RC1:** Production real-money financial traffic or public multi-tenant SaaS exposure without completing [POST_RC1_ROADMAP.md](POST_RC1_ROADMAP.md).

## 5. Known Limitations & External Production Prerequisites

Summary (full table in [RC1_KNOWN_LIMITATIONS.md](RC1_KNOWN_LIMITATIONS.md) and [POST_RC1_ROADMAP.md](POST_RC1_ROADMAP.md)):
- `StripeRefundTestAdapter` rejects live keys (`sk_live_`/`rk_live_`) and is blocked when `APP_ENV=production`.
- No universal exactly-once guarantee across arbitrary external providers.
- Dashboard UI supports `legacy_shared_key`/`hybrid` in-memory login only (`oauth2-proxy`/BFF required for production SSO).
- Deferred hardening items: `PH-16` (digest pinning), `PH-19` (managed backups/PITR), `PH-20` (Redis fail-open review), `PH-21` (fetch-time DNS/IP pinning).
- External production dependencies: CA-issued TLS automation, OIDC IdP + BFF, managed PostgreSQL 16 & Redis 7 HA, secrets manager, CI CVE/SBOM scanning, off-host log/metrics/alerting, and live payment certification.

## 6. Pre-Release Checklist (Before Tagging)

- [ ] Review and merge `week12-public-release` into `master` via pull request.
- [ ] Verify GitHub Actions CI passes (backend, frontend, Docker API/worker builds).
- [ ] Confirm zero secrets, `.env` files, or real keys appear in the diff.
- [ ] Publish GitHub **pre-release** labeled `v0.1.0-rc.1` (explicitly marked RC1 / non-production).
- [ ] Attach links to `docs/QUICKSTART.md`, `docs/release/RC1_ACCEPTANCE_REPORT.md`, `docs/release/RC1_KNOWN_LIMITATIONS.md`, and `docs/release/POST_RC1_ROADMAP.md`.

## 7. Rollback Strategy

- **Application rollback:** Redeploy the previous container image tag (`api` and `worker`).
- **Database migrations:** Only run `alembic downgrade` when safe and verified; migrations `c4d9e8f1a2b3` and `d7f2a9c4b1e8` guard against dropping active data. Prefer forward-fix migrations over destructive rollbacks.
- **Git / release tag rollback:** Mark a defective pre-release as superseded on GitHub and publish `v0.1.0-rc.2` rather than force-moving published tags.

## 8. Security Disclosure Process

No standalone `SECURITY.md` currently exists. Until one is added, report suspected vulnerabilities privately via **GitHub Security Advisories** ("Report a vulnerability" on `https://github.com/VenkateshGN/Agent_Guard`) rather than opening a public issue. Include affected commit/version, reproduction steps, and impact. Never include real credentials or live customer data in reports.
