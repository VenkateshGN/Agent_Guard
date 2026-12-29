# AgentGuard — RC1 Acceptance Report

- **Release candidate:** `RC1` (`v0.1.0-rc1` candidate — **no Git tag created yet**)
- **Baseline branch:** `week10-production-hardening`
- **Starting commit:** `c38acaf89e92770dc2167351b35f71d4972cdbdc` (`c38acaf`)
- **Date:** 2026-12-29
- **Final verdict:** **`RC1-READY`** *(NOT `PRODUCTION-READY` — see Section 6)*

## 1. Environment Details

- **Host OS:** Windows (PowerShell `pwsh`)
- **Python (system PATH):** `3.10.11` (`uv` manages Python `3.12.15` per `.python-version`)
- **Package manager:** `uv 0.12.23` (`uv.lock` revision 5)
- **Node.js / npm:** `v22.17.1` / `10.9.2`
- **Docker / Compose:** `27.2.0 (linux/amd64)` / `v2.29.2-desktop.2`
- **Local CVE/SAST scanners:** None installed (`pip-audit`, `bandit`, `trivy`, `grype`, `syft`, `osv-scanner` all absent)

## 2. Phase-by-Phase Acceptance Matrix

| Phase | Scope | Status | Summary |
|---|---|---|---|
| **Phase 1** | Repository & clean-checkout reproducibility | **PASS** | `git archive HEAD` → `uv sync --locked` (Python `3.12.15`, 56 packages, exit `0`) and `npm ci` (388 packages) + `typecheck`/`lint`/`vitest` `23/23`/`build` (all exit `0`). |
| **Phase 2** | Fresh PostgreSQL 16 & Redis 7 acceptance | **PASS** | Fresh DB upgraded cleanly to `d7f2a9c4b1e8` (idempotent re-run, 13 tables = 12 ORM + `alembic_version`, 16 FKs, 9 unique constraints, 70 indexes). Operator DB timeout/pool overrides verified live in both `api` & `worker`. Redis 7 runs as non-root `redis`, rejects wrong password (`WRONGPASS`), exposes zero `--requirepass` in `ps`, and persists AOF state across restart. |
| **Phase 3** | Five-service Docker deployment & Nginx | **PASS** | Fresh `ag-rc1-live` & `ag-rc1-insp` stacks reached `healthy` on all 5 services (`postgres`, `redis`, `api`, `worker`, `nginx`). Hardening, resource limits, log rotation, network isolation (`internal: true`), HTTP→HTTPS `301`, TLS security headers, `/metrics` `403`, `/nginx-health` loopback-only, and `1.1 MiB`→`413` all verified live. |
| **Phase 4** | API, auth, RBAC, docs exposure & bounds | **PASS** | Live `/health` `200`, `/ready` `200`, `/docs`/`/redoc`/`/openapi.json` `404` in production, body size limit `413`. Auth/OIDC/JWKS/RBAC/rate-limit/input security suites all green in full `pytest` run. |
| **Phase 5** | Python SDK & LangGraph agent integration | **PASS** | `sdk/python/pyproject.toml` and `integrations/langgraph/pyproject.toml` verified. `test_python_sdk_integration.py`, `test_langgraph_integration.py`, and `test_langgraph_refund_agent_integration.py` passed against live PostgreSQL 16. |
| **Phase 6** | Financial safety & idempotency (Scenarios A–H) | **PASS** | Verified via `test_week8_e2e_stripe_scenarios.py`, `test_stripe_refund_integration.py`, `test_recovery_end_to_end.py`, `test_phase2_recovery_reliability.py`, `test_phase3a_reliability_db.py`, `test_recovery_lifecycle_races.py`, and `test_pr2_remediation.py`. Zero blind retries or duplicate refunds. |
| **Phase 7** | Policy, approval, verification & recovery | **PASS** | All policy, approval, expiration, cancellation, mismatch, diagnosis, and recovery decision suites passed (`test_approvals_*`, `test_policy_engine.py`, `test_risk_engine.py`, `test_safety_engine.py`, `test_execution_verification.py`, `test_diagnosis_*`, `test_recovery_*`). |
| **Phase 8** | Worker, observability & graceful shutdown | **PASS** | Live `worker` emitted `service: "agentguard-worker"`, completed 3 scheduled jobs (`0` failures), returned `401` (no/wrong token) and `200` (valid Bearer) on internal `:9101/metrics` with heartbeat & `agentguard_worker_jobs_by_status`, and stopped cleanly (`exit_code=0`, `oom=false`, deferred signal log). |
| **Phase 9** | Frontend & live dashboard acceptance | **PASS** | Live browser inspection against isolated API/PG/Redis (`rev-rc1`) verified `/login`, `/`, `/agents`, `/actions`, `/approvals`, `/executions`, `/executions/{id}`, `/recovery`, `/audit-logs`, `/settings`. Zero console errors, zero HTTP ≥ 400 responses, explicit `UNKNOWN` ≠ `FAILED`/`SUCCEEDED` rendering, clean responsive layouts at `768×800` and `390×844`. |
| **Phase 10** | Security, docs & release artifacts | **PASS WITH NON-BLOCKING ISSUES** | `109/109` internal links valid. Fixed stale references in `README.md` and `docs/interview/security-testing-and-production.md`. No local CVE/SAST scanner installed; `PH-16`/`19`/`20`/`21` remain deferred (see [RC1_KNOWN_LIMITATIONS.md](RC1_KNOWN_LIMITATIONS.md)). |

## 3. Financial Safety Scenario Verification (Phase 6)

| Scenario | Evidence | Result |
|---|---|---|
| **A — Successful refund** | `test_week8_e2e_stripe_scenarios.py` (approved → 1 execution → 1 refund → `SUCCEEDED` + `VERIFIED`) | **PASS** |
| **B — Duplicate submission (same idempotency key & concurrent)** | `test_idempotency_security.py`, `test_gateway_api.py`, `test_execution_api.py` (no duplicate execution/refund) | **PASS** |
| **C — Same payload, distinct idempotency keys** | API contract intentionally scopes deduplication to caller `(agent_id, idempotency_key)` — distinct keys create separate logical actions (`test_idempotency_security.py`, `test_gateway_service.py`) | **PASS (documented boundary)** |
| **D — Provider timeout after side effect (known ref)** | `test_week8_e2e_stripe_scenarios.py` Scenario B1 (`UNKNOWN` → reconcile via known ref → `SUCCEEDED` + `VERIFIED`, 0 blind retries) | **PASS** |
| **E — Unknown provider reference** | `test_week8_e2e_stripe_scenarios.py` Scenario B2 (`external_reference = NULL`, `supports_authoritative_absence = False` → `UNKNOWN` → `ESCALATED`) | **PASS** |
| **F — Authoritative `ABSENT`** | `test_reconciliation_decision_hook.py`, `test_recovery_end_to_end.py`, `test_pr2_remediation.py` (stale approved `RETRY` cancelled; retry allowed only under policy) | **PASS** |
| **G — `INDETERMINATE`** | `test_recovery_end_to_end.py`, `test_phase2_recovery_reliability.py`, `test_pr2_remediation.py` (remains unresolved; approved retry not consumed) | **PASS** |
| **H — Worker crash & recovery** | `test_worker_db.py`, `test_worker_unit.py`, `test_phase3a_reliability_db.py`, live `SIGTERM` drain test (lease expiry, `claim_generation` fencing, zero duplicate side effect) | **PASS** |

## 4. Minor Observations & Documentation Updates

- **Fixed (Low, docs only):**
  - Updated [README.md](../../README.md) test file counts (`39` unit / `28` integration / `21` security), latest verified backend run (`791 passed, 1 skipped, 1 warning` on `c38acaf`), and roadmap status (Weeks 9–11).
  - Updated [docs/interview/security-testing-and-production.md](../interview/security-testing-and-production.md) line 85 from stale `uv:0.6.6` to `uv:0.12.23`.
- **Environment observation (not a repo defect):** Existing pre-PH-01 dev container `agentguard-redis` (created `2026-12-25`) was still running an older command (`root redis-server`); it was left untouched. Both `docker-compose.prod.yml` and an isolated container running the current `docker-compose.yml` Redis command were verified running as non-root `redis` with zero `--requirepass` in process arguments.
- **Historical doc note:** `docs/week7-background-worker-scheduler.md:134` references the old floating dev worker tag as a historical Week 7 snapshot and was intentionally left unchanged.
- **Code changes required:** **None.** Zero Critical, High, or Medium application defects were discovered during RC1 acceptance.

## 5. Companion Release Artifacts

- [RC1_DEPLOYMENT_CHECKLIST.md](RC1_DEPLOYMENT_CHECKLIST.md)
- [RC1_KNOWN_LIMITATIONS.md](RC1_KNOWN_LIMITATIONS.md)
- [RC1_TEST_EVIDENCE.md](RC1_TEST_EVIDENCE.md)

## 6. Readiness Verdict

**`RC1-READY`**. All 15 critical RC1 acceptance gates passed with live PostgreSQL 16, Redis 7, Docker Compose, Nginx TLS, API, SDK/LangGraph, worker, and browser UI evidence, and zero Critical/High defects remain.

AgentGuard is **not `PRODUCTION-READY`** because external production infrastructure and deferred hardening items (`PH-16`, `PH-19`, `PH-20`, `PH-21`, live payment adapter, external IdP/OIDC BFF, real TLS certificate automation, managed PG/Redis HA, secrets manager, off-host log/metrics/alerting, and automated CVE/SAST scanning) are not provisioned or verified in a production environment.
