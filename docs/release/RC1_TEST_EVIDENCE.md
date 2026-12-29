# AgentGuard — RC1 Test Evidence

- **Branch / commit:** `week10-production-hardening` / `c38acaf89e92770dc2167351b35f71d4972cdbdc`
- **Date:** 2026-12-29

## 1. Automated Backend, Lint & Clean-Checkout Evidence

| Check | Exact Command / Scope | Exit Code | Result |
|---|---|---|---|
| Clean checkout backend | `git archive HEAD` → `uv sync --locked --no-progress` | `0` | CPython `3.12.15`, 56 packages installed in `1.70s` |
| Clean checkout frontend install | `npm ci --no-audit --no-fund` (in temp checkout `frontend/`) | `0` | 388 packages installed in `20s` |
| Clean checkout frontend typecheck | `npm run typecheck` (`tsc --noEmit`) | `0` | Passed |
| Clean checkout frontend lint | `npm run lint` (`eslint src`) | `0` | Passed |
| Clean checkout frontend tests | `npm run test -- --run` (`vitest run`) | `0` | `4/4` files, **`23/23` tests passed** (`15.85s`) |
| Clean checkout frontend build | `npm run build` (`tsc --noEmit && vite build`) | `0` | Built in `15.29s` (`index-*.js`: `700.90 kB` / `192.82 kB` gzip) |
| Full backend suite | `uv run --no-sync pytest -q -rs` (live PG 16 & Redis 7) | `0` | **`791 passed, 1 skipped, 1 warning`** in `135.24s` |
| Skipped test | `tests/unit/test_stripe_refund_adapter.py:358` | — | Opt-in live Stripe Test Mode (`AGENTGUARD_RUN_LIVE_STRIPE_TESTS=1`) |
| Warning | `langgraph/cache/base/__init__.py:8` | — | Upstream `LangChainPendingDeprecationWarning` |
| Ruff lint | `uv run --no-sync ruff check .` | `0` | `All checks passed!` |
| Ruff format | `uv run --no-sync ruff format --check .` | `0` | `285 files already formatted` |
| Whitespace / diff | `git diff --check` | `0` | Clean |
| Doc links | Python regex checker across 15 core Markdown docs | `0` | `109` internal links checked, **`0` broken** |

Test suite file counts verified: `39` unit (`tests/unit/`), `28` integration (`tests/integration/`), `21` security (`tests/security/`).

## 2. Live PostgreSQL 16 & Redis 7 Acceptance Evidence (`ag-rc1-live`)

- **Alembic upgrade head (empty DB):** Applied 5 revisions cleanly (`fb770b6b9edb` → `847199fa0996` → `ff0546ee56fe` → `c4d9e8f1a2b3` → `d7f2a9c4b1e8`).
- **Alembic current / idempotency:** `d7f2a9c4b1e8 (head)`; second `upgrade head` succeeded with zero operations.
- **Schema counts:** `13` tables (12 ORM tables + `alembic_version`), `16` foreign keys, `9` unique constraints, `70` indexes.
- **Redis 7 production ACL secrecy & persistence:**
  - `ps -o user,args`: `redis    redis-server *:6379` (non-root, zero `--requirepass` / plaintext password).
  - Wrong password: `AUTH failed: WRONGPASS invalid username-password pair or user is disabled.`
  - Unauthenticated: `NOAUTH Authentication required.`
  - `SET rc1:persist ok EX 120` → `docker compose restart redis` → `GET rc1:persist` → **`ok`**.
- **Redis 7 dev ACL isolated check (`ag-rc1-devredis`):** `ps -o user,args` showed `redis    redis-server *:6379`; authenticated `PING` returned `PONG`.

## 3. Live Five-Service Production Compose Evidence (`ag-rc1-live` & `ag-rc1-insp`)

- **Build contexts (`.dockerignore` active):** `api` `19.51kB` (cached) / `119.15kB` (fresh layer); `worker` `18.15kB` (cached) / `127.28kB` (fresh layer).
- **Network isolation:** `ag-rc1-live_internal` verified `Internal=true`.
- **Container runtime inspection (`ag-rc1-insp`):**
  - `api`: `health=healthy`, `user=agentguard`, `ro=true`, `cap_drop=["ALL"]`, `sec=["no-new-privileges:true"]`, `mem=536870912`, `nanocpus=1000000000`, `tmpfs={"/tmp":""}`, `log=json-file (10m x 5)`, `nets=["edge","internal"]`, `published_ports={}`.
  - `worker`: `health=healthy`, `user=agentguard`, `ro=true`, `cap_drop=["ALL"]`, `sec=["no-new-privileges:true"]`, `mem=536870912`, `nanocpus=1000000000`, `tmpfs={"/tmp":""}`, `log=json-file (10m x 5)`, `nets=["internal"]`, `published_ports={}`.
  - `nginx`: `health=healthy`, `ro=true`, `cap_drop=["ALL"]`, `cap_add=["CHOWN","SETGID","SETUID","NET_BIND_SERVICE"]`, `sec=["no-new-privileges:true"]`, `mem=134217728`, `nanocpus=500000000`, `tmpfs={"/tmp":"","/var/cache/nginx":"","/var/run":""}`, `log=json-file (10m x 5)`, `nets=["edge"]`, `published_ports` `80`/`443` only.
- **Operator DB override propagation (live inside running containers):**
  - `api settings`: `pool_size=7`, `max_overflow=12`, `pool_timeout=25`, `pool_recycle=900`, `connect_timeout=7`
  - `api PG`: `statement_timeout='20s'`, `lock_timeout='4s'`, `idle_in_transaction_session_timeout='45s'`
  - `worker settings`: `7 12 25 900 7`
  - `worker PG`: `statement_timeout='20s'`, `lock_timeout='4s'`, `idle_in_transaction_session_timeout='45s'`
- **Nginx & Edge TLS checks:**
  - `nginx -t`: `syntax is ok`, `test is successful` (zero deprecation warnings).
  - `http://172.31.101.10/health` → `301 https://172.31.101.10/health`.
  - `https://172.31.101.10/health` → `200 {"status":"ok","service":"AgentGuard","version":"0.1.0","environment":"production"}`.
  - Security headers present: `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none';`.
  - `https://172.31.101.10/ready` → `200 {"status":"ready","checks":{"database":"ok","redis":"ok"}}`.
  - `/docs`, `/redoc`, `/openapi.json` → `404`; `/metrics` → `403`; `1.1 MB` POST → `413`.
  - `http://172.31.101.10:8080/nginx-health` → `BLOCKED URLError`; `http://127.0.0.1:8080/nginx-health` → `200 ok`.
- **Worker metrics & graceful shutdown:**
  - `http://worker:9101/metrics`: unauth `401`, wrong Bearer `401`, valid Bearer `200` (`agentguard_worker_heartbeat_unix_seconds=True`, `agentguard_worker_jobs_by_status=True`).
  - Worker completed `WORKER_MAINTENANCE`, `APPROVAL_EXPIRATION`, `STALE_EXECUTION_SCAN` (`jobs_completed: 3`, `job_failures: 0`, `service: "agentguard-worker"`).
  - `docker compose stop worker api`: `worker exit_code=0 oom=false`, `api exit_code=0 oom=false`, deferred log `"Received shutdown signal 15; finished draining active jobs"`.
- **Cleanup verified:** Zero leftover `ag-rc1*` containers, networks, volumes, or images.

## 4. Live Browser Dashboard Acceptance Evidence (Phase 9)

- Isolated `postgres:16-alpine` + `redis:7-alpine` seeded with synthetic showcase data, served by live `uvicorn` (`127.0.0.1:8000`) and Vite (`localhost:5173`).
- Verified pages: `/login`, `/`, `/agents`, `/actions` (plus detail drawers), `/approvals`, `/executions`, `/executions/{id}`, `/recovery`, `/audit-logs`, `/settings` (`CONNECTED`).
- Verified `UNKNOWN` execution warning explicitly distinguishes `UNKNOWN` from `FAILED`/`SUCCEEDED` (`Outcome UNKNOWN — NOT confirmed FAILED`, `NETWORK_TIMEOUT`, `POTENTIALLY_EXECUTED`, `RECONCILE / APPROVED`).
- Zero console errors, zero HTTP ≥ 400 API responses, clean responsive rendering at `768×800` and `390×844` (no page overflow or table clipping).
- Host-verified browser origin: `http://localhost:5173` (blocked origins: `none`). All temporary processes and containers terminated afterward.
