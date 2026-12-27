# Deployment Architecture

This diagram reflects the **exact** topology defined in `docker-compose.prod.yml` and `deploy/nginx/agentguard.conf`. It does not depict containers or managed services that are absent from the repository.

## Production Docker Compose Topology (`docker-compose.prod.yml`)

```mermaid
flowchart TB
    subgraph Internet["External / Trusted Caller Networks"]
        AGENTS["External AI Agents & SDK"]
        OPERATORS["Operators / Dashboard Client\n(SPA served externally; not in Compose)"]
        PROM["Internal Prometheus Scraper\n(Bearer METRICS_AUTH_TOKEN)"]
    end

    subgraph EdgeNet["Docker Network: edge"]
        NGINX["nginx (nginx:1.27-alpine)\nPorts 80 (redirect) / 443 (TLS 1.2/1.3)\nBlocks public /metrics (403)\n1m body limit + rewrites X-Forwarded-For"]
        API["api (Dockerfile.api)\nFastAPI + Uvicorn (:8000)\nAPP_ENV=production, REVIEWER_AUTH_MODE=oidc\n/health, /ready, protected /metrics"]
    end

    subgraph InternalNet["Docker Network: internal (internal: true — no outbound internet)"]
        WORKER["worker (Dockerfile.worker)\npython -m app.workers.main\nWORKER_METRICS_PORT=9101 (internal only)"]
        PG["postgres (postgres:16-alpine)\nNo published host port\nVolume: agentguard_pg_prod"]
        RD["redis (redis:7-alpine)\nAOF + --requirepass\nNo published host port\nVolume: agentguard_redis_prod"]
    end

    subgraph ExternalDeps["External Services (HTTPS Configured via Env)"]
        IDP["External OIDC Identity Provider\n(OIDC_ISSUER / OIDC_JWKS_URL)"]
        OTLP["Optional OTLP Collector\n(OTEL_EXPORTER_OTLP_ENDPOINT)"]
        EXTPROV["Future Production Provider\n(Stripe Test Adapter blocked in prod)"]
    end

    AGENTS -->|"HTTPS :443"| NGINX
    OPERATORS -->|"HTTPS :443"| NGINX
    NGINX -->|"HTTP http://api:8000"| API

    API -->|"psycopg"| PG
    API -->|"redis:// / rediss://"| RD
    API -->|"JWT JWKS fetch"| IDP
    API -.->|"Redacted OTLP spans"| OTLP
    API -.->|"Not registered in MVP prod"| EXTPROV

    WORKER -->|"SKIP LOCKED jobs & audit"| PG
    PROM -.->|"Internal scrape :9101/metrics"| WORKER
    PROM -.->|"Internal scrape :8000/metrics"| API
```

## Service-by-Service Summary (`docker-compose.prod.yml`)

| Service | Image / Build | Networks | Exposed Ports | Persistent Volume | Notes |
| --- | --- | --- | --- | --- | --- |
| **`nginx`** | `nginx:1.27-alpine` | `edge` | `80:80`, `443:443` | Bind mounts: `deploy/nginx/agentguard.conf` & `${TLS_CERT_DIR}` (`:ro`) | Terminates TLS, redirects HTTP→HTTPS, sets security headers, blocks `/metrics`, enforces `client_max_body_size 1m`, rewrites forwarding headers. |
| **`api`** | Build `Dockerfile.api` | `edge`, `internal` | Internal `8000` only | None | Enforces `APP_ENV=production`, `REVIEWER_AUTH_MODE=oidc`, `METRICS_AUTH_TOKEN`, `TRUSTED_PROXY_CIDRS`, `CORS_ALLOWED_ORIGINS`. |
| **`worker`** | Build `Dockerfile.worker` | `internal` only | Internal `9101` (`/metrics`) | None | Runs durable background scheduler and job processors; isolated from `edge` network. Requires `OIDC_*` env vars because `Settings` validates `REVIEWER_AUTH_MODE=oidc` in `production`. |
| **`postgres`** | `postgres:16-alpine` | `internal` only | None published | `agentguard_pg_prod` | Persistent source of truth (12 tables, Alembic head `d7f2a9c4b1e8`). |
| **`redis`** | `redis:7-alpine` | `internal` only | None published | `agentguard_redis_prod` | Distributed rate-limit state with AOF enabled and `--requirepass`. |

## Gaps & Important Deployment Notes

1. **No frontend container in `docker-compose.prod.yml`:** The React dashboard (`frontend/`) builds static assets via `npm run build` (`frontend/dist/`) that must be hosted separately or added to Nginx. Additionally, the current frontend login UI supports `legacy_shared_key` / `hybrid` headers only—not OIDC-only login or BFF/PKCE.
2. **Commented-out `oauth2-proxy` template:** `deploy/nginx/agentguard.conf` includes commented configuration showing where an optional `oauth2-proxy` BFF/PKCE service would integrate once an external IdP is deployed; no `oauth2-proxy` container is defined in Compose.
3. **Worker `internal: true` network:** Because `worker` is attached only to `internal`, it cannot reach external internet endpoints directly (such as external OTLP collectors or external provider APIs) unless routed through an internal collector/egress proxy or given explicit egress networking in a real deployment.
4. **No live payment adapter in `production`:** `STRIPE_REFUND_ADAPTER_ENABLED=true` is hard-rejected when `APP_ENV=production` and is not configured in `docker-compose.prod.yml`.
5. **OTLP opt-in flag not pre-wired in Compose:** `OTEL_ALLOW_INSECURE_HTTP` defaults to `false` in `Settings` (requiring `https://` in `production`). Add it explicitly only for trusted internal Docker/in-cluster collectors.
6. **Health & Metrics:**
   - API liveness: `GET /health` (independent of DB/Redis).
   - API readiness: `GET /ready` (checks PostgreSQL; reports advisory Redis status without failing readiness on Redis outage).
   - API metrics: `GET /metrics` (Bearer-token protected; blocked externally by Nginx `location = /metrics { deny all; }`).
   - Worker metrics: `GET :9101/metrics` (Bearer-token protected; `internal` network only).

## Development Topology Contrast (`docker-compose.yml`)

| Aspect | Development (`docker-compose.yml`) | Production (`docker-compose.prod.yml`) |
| --- | --- | --- |
| **Services started by default** | `postgres` (`localhost:5433`), `redis` (`localhost:6379`) | `postgres`, `redis`, `api`, `worker`, `nginx` |
| **API & Dashboard** | Run natively (`uvicorn`, `npm run dev` on `:5173`) | API in Docker; frontend hosted externally |
| **Worker** | Native (`uv run python -m app.workers.main`) or opt-in `--profile worker` | Always enabled on `internal` network |
| **Demo provider** | Standalone loopback `examples/local_stripe_provider/server.py` | Absent |
| **Network isolation** | Published host ports for local dev | `internal: true` network; zero public DB/Redis ports |
