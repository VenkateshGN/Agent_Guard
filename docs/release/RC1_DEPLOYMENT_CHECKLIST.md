# AgentGuard — RC1 Deployment & Release Checklist

Use this checklist when promoting AgentGuard RC1 (`c38acaf`) to a local demo or internal staging environment.

## Pre-Deployment / Repository Integrity
- [x] Branch verified (`week10-production-hardening`, base commit `c38acaf89e92770dc2167351b35f71d4972cdbdc`).
- [x] Clean-checkout `uv sync --locked` passes (Python `3.12`).
- [x] Clean-checkout `frontend/` `npm ci`, `typecheck`, `lint`, `test -- --run`, and `build` pass.
- [x] `ruff check .`, `ruff format --check .`, and `git diff --check` pass.
- [x] `docker compose -f docker-compose.prod.yml config -q` passes.
- [x] Internal documentation links verified (`109/109`).

## Database & Redis
- [x] Fresh PostgreSQL 16 initializes cleanly via `alembic upgrade head` (head: `d7f2a9c4b1e8`).
- [x] Re-running `alembic upgrade head` is a safe no-op.
- [x] Default/overridden `DATABASE_*` pool and timeout settings reach both `api` and `worker`.
- [x] Redis 7 ACL secrets mounted read-only; no `--requirepass` in process arguments; non-root `redis` user.
- [x] Canonical password-free `REDIS_URL` + matching `REDIS_PASSWORD` configured.

## Five-Service Deployment (`docker-compose.prod.yml`)
- [x] `Dockerfile.api` and `Dockerfile.worker` build cleanly with `uv:0.12.23` and pruned `.dockerignore`.
- [x] All five services (`postgres`, `redis`, `api`, `worker`, `nginx`) reach `healthy`.
- [x] `no-new-privileges:true` on all 5 services; `cap_drop: [ALL]` + `read_only: true` + `tmpfs` on `api`, `worker`, `nginx`.
- [x] `postgres`, `redis`, and `worker` attached strictly to `internal: true` network (zero published ports).
- [x] Only `nginx` publishes ports `80` and `443`; `nginx -t` emits zero deprecation warnings.
- [x] HTTP `80` redirects `301` to HTTPS `443`; TLS headers (`HSTS`, `nosniff`, `DENY`, `Referrer-Policy`, `CSP`) verified.
- [x] `/health` `200`, `/ready` `200`, `/docs`/`/redoc`/`/openapi.json` `404`, `/metrics` `403`, `>1 MiB` body `413`.
- [x] `/nginx-health` returns `200` on loopback `127.0.0.1:8080` and is unreachable via edge IP.

## Functional, Safety & Recovery
- [x] API key HMAC, OIDC/JWKS, RBAC, and Redis rate-limit tests pass.
- [x] Python SDK and LangGraph refund agent integrations pass against live PostgreSQL 16.
- [x] Financial safety scenarios A–H verified (no blind retries or duplicate refunds).
- [x] Policy denial, approval enforcement, expiration, mismatch, diagnosis, and recovery tests pass.
- [x] Worker internal `:9101/metrics` requires Bearer auth (`401`/`200`), reports heartbeat & job status counts, and shuts down cleanly (`exit_code=0`).
- [x] Dashboard visually verified against live API (`UNKNOWN` clearly separated from `FAILED`/`SUCCEEDED`, zero console/HTTP errors, responsive at `768×800` & `390×844`).

## Required External Items Before Production (Not Completed in RC1)
- [ ] Replace self-signed TLS certs with CA-issued certificates and automated renewal.
- [ ] Provision external OIDC IdP and deploy `oauth2-proxy` (or equivalent BFF/PKCE layer) for the dashboard.
- [ ] Provision managed PostgreSQL 16 HA with WAL archiving/PITR and tested restore drill (`PH-19`).
- [ ] Provision managed Redis 7 HA with `rediss://` TLS and confirm fail-open policy (`PH-20`).
- [ ] Store secrets in a dedicated secrets manager (never `.env` files on shared hosts).
- [ ] Pin base image digests (`PH-16`) and run automated container/dependency CVE + SAST scans in CI.
- [ ] Evaluate fetch-time DNS/IP pinning (`PH-21`) if outbound URLs ever become non-operator-controlled.
- [ ] Configure off-host log shipping, Prometheus scraping, OpenTelemetry collector, alerting, and incident response runbooks.
- [ ] Complete live payment-provider certification before enabling real-money traffic (`StripeRefundTestAdapter` is Test Mode only and blocked in `production`).
