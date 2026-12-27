# Security Architecture

AgentGuard enforces layered, **deterministic** security controls across ingress, authentication, authorization, governance, outbound networking, logging, and persistence. No LLM participates in authentication, authorization, policy evaluation, risk scoring, or recovery approval.

## Trust Boundaries & Control Layers

```mermaid
flowchart TD
    subgraph Untrusted["Untrusted Network Zone"]
        AG["AI Agents\n(API Key: ag_{env}_{prefix}.{secret})"]
        RV["Human Reviewers / Operators\n(OIDC JWT or Legacy/Hybrid Key)"]
    end

    subgraph EdgeGuards["Layer 1: HTTP Edge (app/core/http_middleware.py & app/main.py)"]
        HDR["SecurityHeadersMiddleware\nnosniff, DENY, Referrer-Policy,\nno-store (/api*), HSTS (prod only)\n(CSP set by Nginx: agentguard.conf)"]
        SIZE["RequestBodySizeLimitMiddleware\n1 MiB default (413 before JSON parse)"]
        DOCS["OpenAPI /docs, /redoc, /openapi.json\nDisabled when APP_ENV=production"]
        EXC["Exception Handlers\nStrip raw input; redact loc/msg/detail"]
    end

    subgraph AuthN["Layer 2: Authentication & RBAC"]
        AGAUTH["Agent Auth (gateway/dependencies.py)\nPeppered HMAC-SHA256/512\nConstant-time hmac.compare_digest"]
        RVAUTH["Reviewer Auth (approvals/dependencies.py)\nMode: legacy_shared_key / hybrid / oidc\n(prod enforces oidc only)"]
        OIDC["OIDCVerifier & JWKSCache (app/core/oidc.py)\nRS256/ES256 only, RSA >= 2048, EC P-256\ntyp in {missing, JWT, at+jwt}\nSingle-flight refresh + 128 KiB cap"]
        RBAC["RBAC (app/core/rbac.py)\nviewer / reviewer / operator / admin\nDefault-deny on unknown/empty roles"]
    end

    subgraph Throttle["Layer 3: Distributed Rate Limiting (Redis 7)"]
        LIM["DistributedRateLimiter\nFixed-window Lua script\nSHA-256 hashed identity keys\nRight-to-left X-Forwarded-For"]
        RD["Redis 7\n(SecretStr redis_url)"]
    end

    subgraph Governance["Layer 4: Deterministic Governance & Execution Gate"]
        SAFE["Safety Engine\nSchema, bounds & secret detection"]
        POL["Policy Engine\nVersioned, default-DENY\nNo RBAC bypass"]
        RISK["Risk Scorer\n0-100 score -> LOW/MED/HIGH/CRITICAL"]
        EXEC["ExecutionController & AdapterRegistry\n(approval gate + subprocess isolation)"]
        PAGE["Pagination Bounds\nMAX_PAGE_OFFSET = 10,000"]
    end

    subgraph Egress["Layer 5: Outbound & Secret Controls"]
        URL["validate_outbound_url()\n(app/core/url_security.py)\nHTTPS enforced in staging/prod\nBlocks userinfo, fragments, query,\nmetadata & unspecified IPs"]
        RED["Centralized Redaction\n(app/core/redaction.py)\nLogs, tracebacks, stack_info, OTel spans,\nworker error summaries & read-side dashboard DTOs"]
        STRP["StripeRefundTestAdapter\nTest keys only; blocked in prod\n256 KiB streaming cap; no redirects"]
    end

    subgraph Storage["Layer 6: Durable Data & Audit"]
        PG["PostgreSQL 16\nAgent-scoped queries (IDOR defense)\nAppend-only audit_events\nNo raw API keys or idempotency leaks"]
    end

    AG --> HDR --> SIZE --> AGAUTH
    RV --> HDR --> SIZE --> RVAUTH
    RVAUTH --> OIDC --> RBAC
    AGAUTH --> LIM
    RVAUTH --> LIM
    LIM <--> RD
    AGAUTH & RBAC --> SAFE --> POL --> RISK --> PG
    RISK -->|"After policy / approval gate"| EXEC
    EXEC --> STRP
    EXEC --> PG
    SAFE & POL --> PAGE
    URL -.->|"Config & init checks"| OIDC
    URL -.->|"Config & init checks"| STRP
    RED -.->|"Sanitizes logs, spans & errors"| EXC
    RED -.->|"Read-side DTO projection & worker summaries"| PG
```

## Authentication & Authorization Matrix

| Principal | Mechanism | Roles / Scope | Production Requirement |
| --- | --- | --- | --- |
| **AI Agent** | `Authorization: Bearer ag_{env}_{prefix}.{secret}` verified via peppered HMAC-SHA256/512 + dummy constant-time check | Scoped strictly to owning `agent_id` (cross-agent reads return `404`) | Always enabled; no public agent-registration endpoint (`app/cli.py` only). |
| **Human Reviewer (`oidc`)** | Verified JWT signature (`RS256`/`ES256`), `iss`, `aud`, `exp`, `nbf`, `iat`, `sub`, `typ`, and `roles` claim | `viewer`, `reviewer`, `operator`, `admin` mapped via `ROLE_PERMISSIONS` (`app/core/rbac.py`) | **Mandatory** when `APP_ENV=production` (`Settings` + lifespan fail closed). |
| **Human Reviewer (`legacy_shared_key` / `hybrid`)** | `X-Reviewer-Key` + caller-supplied `X-Reviewer-ID` | Grants `admin` role in legacy mode | **Prohibited** in `APP_ENV=production`; allowed in dev/test/staging only. |
| **Metrics Scraper** | `Authorization: Bearer <METRICS_AUTH_TOKEN>` (constant-time compare, duplicate headers rejected, min 32 chars) | `/metrics` on API and worker (`9101`) | Fails closed when token unset; required in `staging`/`production` when enabled. |

## RBAC Role-to-Permission Summary (`app/core/rbac.py`)

| Role | Read (`dashboard`, `audit`, `approval`, `diagnosis`, `recovery`) | `approval:decide`, `recovery:decide` | `approval:expire`, `execution:operate`, `recovery:execute` | `security:config:manage` |
| --- | :---: | :---: | :---: | :---: |
| `viewer` | ✅ | ❌ | ❌ | ❌ |
| `reviewer` | ✅ | ✅ | ❌ | ❌ |
| `operator` | ✅ | ✅ | ✅ | ❌ |
| `admin` | ✅ | ✅ | ✅ | ✅ |

> RBAC **never** overrides policy `DENY`, risk thresholds, adapter capability flags, or human-approval gates.

## Rate-Limit Fail Modes (`app/core/rate_limit/policies.py`)

| Scope Category | Redis Outage Behavior | Rationale |
| --- | --- | --- |
| `AGENT_SENSITIVE_SUBMIT` (`payment.*`, `billing.*`, `refund.*`, `payout.*`, `invoice.*`), `EXECUTION_EXECUTE`, `REVIEWER_APPROVAL`, `REVIEWER_RECOVERY_EXECUTE`, `AUTH_FAILURE_REVIEWER` | **FAIL CLOSED (`503`)** | Side-effecting financial/approval/retry paths and reviewer auth brute-force protection must not run unthrottled. |
| `AUTH_FAILURE_AGENT` | **FAIL CLOSED** in `production` (default); configurable in dev/test | Prevents unlimited bogus API-key probing during Redis outages in production. |
| `AGENT_READ`, `RECONCILIATION`, `DIAGNOSIS_READ`, `REVIEWER_VERIFY`, `REVIEWER_RECOVERY`, `DASHBOARD_READ`, `DASHBOARD_AUDIT_READ` | **FAIL OPEN** | Read-only observability and `UNKNOWN` reconciliation/diagnosis stay available during Redis outages. |
| `AGENT_SUBMIT` (non-financial) | Configurable (`rate_limit_default_submit_fail_mode`, default `open`) | Balances availability vs. strict throttling. |

## Outbound URL Security (`app/core/url_security.py`)

- **Applied to:** `oidc_issuer`, `oidc_jwks_url`, `stripe_api_base_url`, and `otel_exporter_otlp_endpoint` (plus defense-in-depth checks in `JWKSCache.__init__` and `StripeRefundTestAdapter.__init__`).
- **Checks:** Structural `urlsplit` parsing, scheme allowlist (`https://` in `staging`/`production`), non-empty hostname, valid port, no embedded credentials, no fragments, no query strings on base URLs, no control chars/embedded whitespace, and blocking cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`), link-local/IMDS (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, IPv4-mapped `::ffff:169.254.169.254`), unspecified (`0.0.0.0`, `::`), multicast, and reserved IPs.
- **OTLP opt-in:** `otel_allow_insecure_http=True` allows plaintext `http://` OTLP **only** for trusted internal collectors; it **never** weakens `oidc_issuer`, `oidc_jwks_url`, or `stripe_api_base_url`.
- **Known limitation:** AgentGuard does **not** perform fetch-time DNS resolution or IP pinning (no DNS-rebinding pinning). Private RFC1918 networks and internal Docker hostnames remain permitted for operator-configured IdPs/collectors.

## Secret Handling & Redaction (`app/core/redaction.py`, `app/core/logging.py`, `app/core/telemetry.py`)

- Sensitive configuration fields (including `database_url`, `redis_url`, `redis_password`, `api_key_pepper`, `reviewer_api_key`, `metrics_auth_token`, `rate_limit_key_secret`, and `stripe_test_api_key`) are `SecretStr`.
- `app/core/redaction.py` redacts AgentGuard keys (`ag_*`, `ag_exec_*`), Stripe keys (`sk_*`, `rk_*`, `whsec_*`), GitHub/AWS/Slack/Google tokens, PEM private-key blocks, Bearer/Basic credentials, JWTs, DB/broker URLs, and colon/equals key-value secrets.
- `is_sensitive_key()` normalizes hyphens and uses exact token matching for `"pan"` so `span_id` and benign keys remain visible.
- Both `JsonLogFormatter` (`staging`/`production`) and `RedactingTextFormatter` (`development`/`test`) redact tracebacks and `stack_info`.
- `RedactingSpanExporter` reconstructs public OpenTelemetry `ReadableSpan` objects before export (no private SDK internals).
- Exception handlers strip raw `input` payloads and redact `loc`, `msg`, and `HTTPException.detail`.

## Production vs. Development / Test Safeguards

| Control | `development` / `test` | `staging` | `production` |
| --- | --- | --- | --- |
| `REVIEWER_AUTH_MODE` | `legacy_shared_key` / `hybrid` / `oidc` | `legacy_shared_key` / `hybrid` / `oidc` | **`oidc` required** |
| `RATE_LIMIT_ENABLED` | Configurable | Configurable | **`true` required** |
| `MockExecutionAdapter` | Enabled | **Disabled** | **Disabled** |
| `StripeRefundTestAdapter` | Allowed (Test keys only) | Allowed (Test keys, `https://`) | **Prohibited** |
| `/docs`, `/redoc`, `/openapi.json` | Enabled | Enabled | **Disabled** |
| HSTS header | Off | Off | **Enabled** |
| `OTEL_CONSOLE_EXPORTER` | Allowed | Allowed | **Disabled** |
| Outbound HTTP (`http://`) | Allowed (incl. loopback) | `https://` required (OTLP opt-in flag) | `https://` required (OTLP opt-in flag) |
| Log format | `RedactingTextFormatter` | `JsonLogFormatter` | `JsonLogFormatter` |
