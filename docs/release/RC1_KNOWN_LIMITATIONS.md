# AgentGuard — RC1 Known Limitations & Deferred Findings

## 1. Environment Scope Distinction

| Capability | Local / Demo | Internal Staging | Production |
|---|---|---|---|
| Reproducible setup & migrations | Ready | Ready | Requires managed PG 16 HA |
| Five-service Compose stack | Ready | Ready | Requires HA/orchestration & CA TLS |
| Auth (HMAC API keys, OIDC API, RBAC) | Ready | Ready (with real IdP) | Dashboard needs BFF/PKCE (`oauth2-proxy`) |
| Payment adapter | Mock & local Stripe Test Mode | Test Mode only | **Not supported** (live keys rejected) |
| Observability | Local JSON logs, `/metrics`, OTel | Needs scrape/collector | Needs off-host shipping & alerting |
| Security scanning | Not run locally | Add CI CVE/SAST | Required release gate |

## 2. Reassessed Deferred Hardening Items

| ID | Description | Current Status | Blocks RC1? | Blocks Staging? | Blocks Production? | Evidence |
|---|---|---|---|---|---|---|
| **PH-16** | Base-image SHA-256 digest pinning in Dockerfiles & Compose | Deferred (version tags pinned, e.g., `python:3.12.10-slim-bookworm`, `uv:0.12.23`, `postgres:16-alpine`, `redis:7-alpine`, `nginx:1.27-alpine`) | No | No | **Yes** | `Dockerfile.api`, `Dockerfile.worker`, `docker-compose.prod.yml` |
| **PH-19** | Managed automated backups, WAL archiving/PITR & restore drills | Deferred (manual `pg_dump`/`pg_restore` procedure documented in `docs/production-deployment-guide.md`) | No | No | **Yes** | `docs/production-deployment-guide.md` §7 |
| **PH-20** | Redis outage fail-open policy reassessment | Deferred (financial/approval/retry/auth-failure scopes already fail **closed `503`**; read/diagnosis scopes intentionally fail **open**) | No | No | Review required | `app/core/rate_limit/policies.py`, `docs/production-deployment-guide.md` §8 |
| **PH-21** | Fetch-time DNS resolution / IP pinning for outbound HTTP | Deferred (structural URL checks, HTTPS requirement outside dev/test, metadata/link-local blocking, and `follow_redirects=False` on OIDC/Stripe are active) | No | No | **Yes** (if URLs become dynamic/untrusted) | `app/core/url_security.py`, `docs/production-deployment-guide.md` §6b |

## 3. Functional & Operational Boundaries

- **No universal exactly-once guarantee:** AgentGuard prevents accidental duplicate calls via caller/execution idempotency separation, subprocess hard timeouts, fail-closed `UNKNOWN` states, and conservative adapter capability flags (`supports_authoritative_absence = False` for Stripe). Providers without authoritative absence lookup escalate safely rather than auto-retrying.
- **Idempotency key boundary (Scenario C):** Deduplication is strictly scoped to `(agent_id, idempotency_key)`. Identical business payloads submitted with **distinct** idempotency keys intentionally create separate logical actions.
- **Stripe Test Mode only:** `StripeRefundTestAdapter` rejects `sk_live_`/`rk_live_` keys and is blocked when `APP_ENV=production`.
- **Dashboard auth:** React UI supports `legacy_shared_key` and `hybrid` modes only (in-memory storage). Production browser SSO requires placing `oauth2-proxy` (or equivalent BFF/PKCE proxy) in front of the API/UI.
- **Stop grace periods vs. blocking I/O:** PostgreSQL timeouts (`connect_timeout=5s`, `statement_timeout=15s`, `lock_timeout=5s`, `idle_in_transaction_session_timeout=30s`) bound DB operations, but `WORKER_STOP_GRACE_PERIOD=45s` does **not** guarantee cancellation of arbitrary blocking DNS or slow-trickle HTTP calls; jobs killed by `SIGKILL` are safely reclaimed via lease expiry and `claim_generation` fencing.
- **Previously deferred Week 9 items:** `L-01` (DB-level audit immutability triggers), `L-03` (optional four-eyes enforcement), `L-05` (deeper sensitivity redaction), `L-07` (worker backoff churn cleanup), `L-08` (cancel-vs-reconcile lock tightening), `I-01` (minor CORS/debug prod guards), multi-tenancy.
- **Pre-existing minor code note:** `app/modules/execution/service.py:476-487` calls `session.rollback()` unguarded inside Phase 3 `except SQLAlchemyError` (unlike `get_db()`, which guards rollback); safety is unaffected because Phase 2 already ran once and status remains `EXECUTING`.
- **No local CVE/SAST scanner:** `pip-audit`, `bandit`, `trivy`, `grype`, `syft`, and `osv-scanner` were not installed in the acceptance environment.
- **Non-blocking warnings:** Upstream `LangChainPendingDeprecationWarning` (`langgraph/cache/base/__init__.py:8`), Vite chunk-size notice (`700.90 kB` raw / `192.82 kB` gzip), and React Router v7 future-flag warnings in Vitest stderr.
