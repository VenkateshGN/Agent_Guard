# AgentGuard — Post-RC1 Production Roadmap

Tracks every remaining gate between **`RC1-READY`** (`v0.1.0-rc.1` candidate) and **`PRODUCTION-READY`**. None of the items below are silently marked complete.

| Gate | Status | Blocks Staging? | Blocks Production? |
|---|---|---|---|
| Container image digest pinning (`PH-16`) | Deferred | No | **Yes** |
| Managed PostgreSQL 16 HA, backups & PITR (`PH-19`) | Deferred | No | **Yes** |
| Managed Redis 7 HA | Deferred | No | **Yes** |
| Redis fail-open policy review (`PH-20`) | Deferred | No | Review required |
| Fetch-time DNS/IP pinning (`PH-21`) | Deferred | No | **Yes** *(if URLs untrusted)* |
| BFF / `oauth2-proxy` + PKCE SSO for dashboard | Deferred | Optional | **Yes** |
| Secrets manager integration | Deferred | No | **Yes** |
| CI vulnerability scanning & SBOM | Deferred | Recommended | **Yes** |
| Off-host logs, metrics & alerting | Deferred | Recommended | **Yes** |
| Live payment-provider certification | Not started | No (Test Mode) | **Yes** |

---

### 1. Container Image Digest Pinning (`PH-16`)
- **Why it matters / Risk:** Mutable tags (`python:3.12.10-slim-bookworm`, `postgres:16-alpine`, `redis:7-alpine`, `nginx:1.27-alpine`, `uv:0.12.23`) can shift upstream and compromise reproducible builds or introduce unexpected CVEs.
- **Required implementation:** Pin every `FROM` and Compose `image:` reference to verified `@sha256:...` digests and automate bump PRs (e.g., Renovate/Dependabot).
- **Acceptance criteria:** Zero unpinned base tags in `Dockerfile.api`, `Dockerfile.worker`, and `docker-compose.prod.yml`; rebuilds succeed in CI.

### 2. Managed PostgreSQL 16 HA, Backups & PITR (`PH-19`)
- **Why it matters / Risk:** Standalone Compose PostgreSQL is a single point of failure; losing audit, execution, or idempotency rows undermines financial traceability.
- **Required implementation:** Provision managed PostgreSQL 16 HA with TLS, automated daily snapshots, continuous WAL archiving/PITR, and encrypted off-region storage.
- **Acceptance criteria:** Automated restore drill succeeds against an isolated instance meeting documented targets (`RPO <= 15m`, `RTO <= 30m`).

### 3. Managed Redis 7 HA
- **Why it matters / Risk:** Single-node Redis outages trip fail-closed (`503`) on financial/approval/retry routes.
- **Required implementation:** Provision managed Redis 7 HA (Sentinel/cluster-compatible single endpoint) with `rediss://` TLS, ACL auth, and failover alerts.
- **Acceptance criteria:** Simulated primary failover recovers rate-limiting within target window with zero credential leakage.

### 4. Redis Fail-Open Policy Review (`PH-20`)
- **Why it matters / Risk:** Read/diagnosis routes intentionally fail open during Redis outages to keep incident response accessible; high-volume abuse could pressure PostgreSQL during an outage.
- **Required implementation:** Load-test fail-open read/diagnosis routes under Redis outage, confirm upstream Nginx/WAF rate caps, and document formal owner sign-off.
- **Acceptance criteria:** Signed policy matrix covering every route scope (`open` vs. `closed`).

### 5. Fetch-Time DNS Resolution & IP Pinning (`PH-21`)
- **Why it matters / Risk:** Structural URL validation blocks known bad schemes/hosts today, but DNS rebinding could bypass structural checks if outbound URLs ever become dynamic or tenant-controlled.
- **Required implementation:** Implement custom transport resolving DNS once per connection, rejecting private/link-local/metadata IPs, and connecting directly to the validated IP while preserving TLS SNI/hostname verification.
- **Acceptance criteria:** Rebinding/private-IP integration tests pass for OIDC, Stripe, and OTLP clients.

### 6. BFF / `oauth2-proxy` + PKCE SSO
- **Why it matters / Risk:** The React dashboard currently supports `legacy_shared_key` and `hybrid` in-memory login only — unsuitable for production multi-user SSO.
- **Required implementation:** Deploy `oauth2-proxy` (or equivalent maintained BFF) behind Nginx implementing Authorization Code + PKCE (`S256`), `Secure; HttpOnly; SameSite=Lax` cookies, CSRF protection, and upstream `Authorization: Bearer <jwt>` injection.
- **Acceptance criteria:** Browser SSO login, RBAC enforcement across `viewer`/`reviewer`/`operator`/`admin`, logout revocation, and zero browser-stored tokens verified end-to-end.

### 7. Secrets Manager Integration
- **Why it matters / Risk:** Host `.env.prod` and local ACL files increase risk of accidental rotation drift or host-level exposure.
- **Required implementation:** Source `DATABASE_URL`, `API_KEY_PEPPER`, `REDIS_PASSWORD`, `METRICS_AUTH_TOKEN`, and OIDC/provider credentials from a dedicated secrets manager (e.g., AWS Secrets Manager, Vault, GCP Secret Manager) with rotation runbooks.
- **Acceptance criteria:** Zero plaintext secrets stored on deployment hosts; rotation tested without downtime.

### 8. CI Vulnerability Scanning & SBOM
- **Why it matters / Risk:** RC1 acceptance had no local CVE/SAST scanner (`pip-audit`, `bandit`, `trivy`, `grype`, `syft`, `osv-scanner` absent).
- **Required implementation:** Add GitHub Actions steps for Python/npm dependency auditing (`pip-audit` / `npm audit`), container scanning (`trivy`), SAST (`bandit`), and CycloneDX/SPDX SBOM generation on every release build.
- **Acceptance criteria:** CI fails on unresolved Critical/High vulnerabilities and attaches SBOM artifacts to releases.

### 9. Off-Host Logs, Metrics & Alerting
- **Why it matters / Risk:** Local Docker `json-file` logs and unscraped `/metrics` endpoints provide no incident visibility or paging in production.
- **Required implementation:** Ship structured JSON logs off-host, scrape API `/metrics` and worker `:9101/metrics` with Prometheus, export redacted OTel traces, and configure alerts for DB down, Redis down > 2m, rising `UNKNOWN` executions, `DEAD_LETTERED > 0`, stale worker heartbeats, and elevated `401`/`429`/`503`.
- **Acceptance criteria:** Synthetic alert drills fire to on-call channel and verify zero credentials in exported logs/spans.

### 10. Live Payment-Provider Certification
- **Why it matters / Risk:** `StripeRefundTestAdapter` intentionally rejects live keys (`sk_live_`/`rk_live_`) and is blocked when `APP_ENV=production`.
- **Required implementation:** Implement and audit a dedicated production adapter with merchant-approved idempotency, webhook verification, reconciliation SLAs, and staged canary rollouts.
- **Acceptance criteria:** Legal/security/finance sign-off plus sandbox-to-canary shadow validation passed.
