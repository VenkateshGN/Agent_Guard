# Week 7 — Step 7B: OIDC Authentication, JWT Validation & Reviewer RBAC

## 1. Architecture Overview

Step 7B adds verified OIDC/JWT human authentication and deterministic server-side RBAC while keeping existing Agent Bearer API-key authentication (`ag_(dev|stg|prd)_...`) completely unchanged for Python SDK and LangGraph callers.

New modules:
- `app/core/rbac.py`: `ReviewerRole`, `Permission`, `ROLE_PERMISSIONS`, `parse_roles()`, `has_permission()`.
- `app/core/oidc.py`: `JWKSCache` (bounded TTL, max 32 keys, minimum refresh cooldown) and `OIDCVerifier` (`PyJWT[crypto]`, explicit `RS256`/`ES256` allowlist).

Updated modules:
- `app/core/config.py`: `REVIEWER_AUTH_MODE` (`legacy_shared_key` | `hybrid` | `oidc`) and OIDC settings with strict startup validation (`https://` enforced outside `development`/`test`).
- `app/modules/approvals/dependencies.py`: phased auth dispatch, zero fallback between JWT and legacy shared key, `X-Reviewer-ID` ignored in OIDC mode (verified JWT `sub` is the sole identity), `require_permission(Permission)`.
- `app/modules/{approvals,execution,dashboard,diagnosis,recovery}/router.py`: server-side RBAC enforcement; clean `ag_` prefix vs. JWT separation on dual-auth `GET` endpoints.
- `app/main.py`: prominent startup `SECURITY WARNING` when `APP_ENV=production` and `REVIEWER_AUTH_MODE != "oidc"`.

## 2. Role & Permission Matrix

| Operation / Endpoint | `viewer` | `reviewer` | `operator` | `admin` |
| --- | :---: | :---: | :---: | :---: |
| View dashboard (`GET /api/v1/dashboard/*` except audit) | Yes | Yes | Yes | Yes |
| View audit logs (`GET /api/v1/dashboard/audit-events`) | Yes | Yes | Yes | Yes |
| View pending approvals (`GET /api/v1/approvals/pending`) | Yes | Yes | Yes | Yes |
| View diagnosis & recovery decisions (`GET`) | Yes | Yes | Yes | Yes |
| Approve / reject actions (`POST /api/v1/approvals/{id}/{approve,reject}`) | No | Yes | Yes | Yes |
| Approve / deny / cancel recovery decisions (`POST /api/v1/recovery-decisions/{id}/{approve,deny,cancel}`) | No | Yes | Yes | Yes |
| Expire overdue approvals (`POST /api/v1/approvals/expire`) | No | No | Yes | Yes |
| Verify / reconcile / sweep executions (`POST /api/v1/executions/{verify,reconcile,sweep-stale,reconcile-unknown}`) | No | No | Yes | Yes |
| Execute approved recovery (`POST /api/v1/recovery-decisions/{id}/execute`) | No | No | Yes | Yes |
| Manage security configuration (`security:config:manage`) | No | No | No | Yes |

> **Invariant:** RBAC never bypasses Policy `DENY`, risk thresholds, adapter capability flags, or human-approval requirements.

## 3. Configuration (`REVIEWER_AUTH_MODE`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `REVIEWER_AUTH_MODE` | `legacy_shared_key` | `legacy_shared_key` \| `hybrid` \| `oidc` (invalid value fails startup) |
| `REVIEWER_API_KEY` | unset | Legacy shared key (used only in `legacy_shared_key` / `hybrid`) |
| `OIDC_ISSUER` | unset | Expected JWT `iss` (`https://` required in `staging`/`production`) |
| `OIDC_AUDIENCE` | unset | Expected JWT `aud` |
| `OIDC_JWKS_URL` | unset | IdP JWKS endpoint (`https://` required in `staging`/`production`) |
| `OIDC_ROLES_CLAIM` | `roles` | JWT claim holding role name(s) (string or list of strings) |
| `OIDC_CLOCK_SKEW_SECONDS` | `60` | Leeway for `exp`/`nbf`/`iat` validation (`0..300`) |
| `OIDC_JWKS_CACHE_TTL_SECONDS` | `300` | Public-key cache TTL (`10..3600`) |
| `OIDC_JWKS_MIN_REFRESH_INTERVAL_SECONDS` | `30` | Cooldown between JWKS refreshes on unknown `kid` (`5..600`) |
| `OIDC_JWKS_TIMEOUT_SECONDS` | `5.0` | HTTP timeout fetching JWKS (`0.5..30`) |

### Mode Behavior
- **`legacy_shared_key`**: Preserves Week 3–6 `X-Reviewer-Key` + `X-Reviewer-ID` behavior (grants legacy `admin` role). Agent keys unchanged.
- **`hybrid`**: Accepts verified OIDC JWT (`Authorization: Bearer <jwt>`) **or** legacy shared key (logs deprecation warning). Mixing both headers returns `401 AMBIGUOUS_AUTH_HEADERS`. An invalid JWT **never** falls back to the legacy key.
- **`oidc`**: Requires verified OIDC JWT strictly. Legacy `X-Reviewer-Key` is rejected `401`. `X-Reviewer-ID` is ignored; `reviewer_id` is always JWT `sub`. Agent `ag_...` API keys are rejected `401`.

## 4. React Dashboard Session Integration Status

The backend OIDC foundation is complete and tested. Because local Docker Compose does not yet host an external IdP or TLS reverse proxy, the **React dashboard retains strictly in-memory credentials** (zero `localStorage`/`sessionStorage` token storage; zero simulated OIDC flow).

**Production dashboard deployment target (Step 7G):**
1. Place an OAuth2/OIDC Backend-for-Frontend proxy (e.g., `oauth2-proxy`) in front of the React SPA and FastAPI `/api/v1/dashboard/*`.
2. Configure **Authorization Code Flow with PKCE** against your IdP.
3. Terminate sessions with **`HttpOnly; Secure; SameSite=Lax`** encrypted cookies + CSRF protection on state-changing requests.
4. Forward only the verified `Authorization: Bearer <access_token>` from the trusted proxy boundary to FastAPI — never expose raw tokens to browser JavaScript or trust unauthenticated `X-Reviewer-ID` headers.

## 5. Phased Migration Checklist

1. Configure your IdP with an API audience (`OIDC_AUDIENCE`), `RS256` or `ES256` signing keys, and a `roles` claim emitting `viewer`/`reviewer`/`operator`/`admin`.
2. Deploy staging with `REVIEWER_AUTH_MODE=hybrid` and confirm OIDC logins succeed for every role.
3. Migrate dashboards/operators off `X-Reviewer-Key` (monitor deprecation warning logs).
4. Switch production to `REVIEWER_AUTH_MODE=oidc` and remove `REVIEWER_API_KEY` from production secrets.

## 6. Security Limitations

- Local React dashboard still uses legacy in-memory key entry until an external IdP + BFF/OAuth2 proxy is deployed.
- `legacy_shared_key` remains default only for backward compatibility with local dev/tests; production **must** run `REVIEWER_AUTH_MODE=oidc`.
- Distributed rate limiting on failed auth attempts is scheduled for **Step 7E**.
