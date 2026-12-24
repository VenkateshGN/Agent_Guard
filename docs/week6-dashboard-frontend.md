# Week 6 — Step 6D: React + TypeScript Administrative Dashboard

This document describes the read-only React + TypeScript administrative dashboard built in `frontend/` on top of the Week 6 Step 6C backend APIs (`/api/v1/dashboard/*`).

## 1. Architecture

Stack: React 18, TypeScript, Vite 6, Tailwind CSS 3, Recharts 2, React Router 6, Lucide React, ESLint 9, and Vitest + React Testing Library.

```text
frontend/src/
  api/
    client.ts          # Fetch client, AbortSignal, canonical ApiError, response shape guards
    dashboard.ts       # All 12 /api/v1/dashboard GET endpoints + /health + /ready
    types.ts           # Exact TypeScript mirrors of backend Pydantic DTOs & enums
  components/
    charts/            # Recharts distribution bar & donut charts (no fabricated time series)
    common/            # StatusBadge, LoadingState, EmptyState, ErrorState, DetailDrawer
    dashboard/         # KpiCard
    layout/            # Responsive AppShell (collapsible sidebar, top bar, status indicator)
    tables/            # Pagination controls
  hooks/
    useAuth.tsx        # Strictly in-memory reviewer session context
    useDashboardQuery.ts # Abortable GET hook with loading/error/refresh support
  pages/
    Login.tsx
    Overview.tsx
    Agents.tsx
    Actions.tsx
    Approvals.tsx
    Executions.tsx
    ExecutionDetails.tsx
    Recovery.tsx
    AuditLogs.tsx
    Settings.tsx
  utils/
    format.ts          # Timestamp formatting, ID truncation, ISO date filter helpers
    redact.ts          # Defense-in-depth sensitive key redaction
  App.tsx
  main.tsx
  index.css
```

## 2. Installation & Development Commands

```powershell
cd frontend
npm install
npm run dev          # Starts Vite dev server on http://localhost:5173
npm run typecheck    # tsc --noEmit
npm run lint         # eslint src
npm run test         # vitest run
npm run build        # tsc --noEmit && vite build
```

## 3. Environment Configuration & Backend Connection

Copy `frontend/.env.example` to `frontend/.env.local` if customization is required:

- `VITE_API_BASE_URL` (default: empty) — leave empty during local development so requests flow through Vite's same-origin dev proxy without requiring CORS changes on FastAPI. Set to an explicit origin in production when hosted on a separate CORS-enabled domain.
- `VITE_DEV_PROXY_TARGET` (default: `http://127.0.0.1:8000`) — target FastAPI backend URL for Vite's `/api`, `/health`, and `/ready` proxy rules.

## 4. Reviewer Authentication

- The login screen collects **Reviewer ID** and **Reviewer Key**, sent on every dashboard request as `X-Reviewer-ID` and `X-Reviewer-Key`.
- Credentials are stored **strictly in React memory** for the current tab only — never in `localStorage`, `sessionStorage`, cookies, URLs, or console logs.
- Cleanly handles `401 INVALID_REVIEWER_CREDENTIALS`, `422 VALIDATION_ERROR` (bad `X-Reviewer-ID`), `503 REVIEWER_AUTH_NOT_CONFIGURED`, and backend network failures.
- Signing out clears the in-memory session; any `401` during an active session clears credentials and redirects to `/login`.
- **Known MVP limitation:** The backend currently uses shared `REVIEWER_API_KEY` authentication with caller-asserted `X-Reviewer-ID`, not per-user OIDC/JWT + RBAC.

## 5. Pages & API Endpoint Mapping

| Route | Page | Backend Endpoint(s) |
| --- | --- | --- |
| `/login` | `Login` | `GET /api/v1/dashboard/overview` (credential check) |
| `/` | `Overview` | `GET /api/v1/dashboard/overview` |
| `/agents` | `Agents` | `GET /api/v1/dashboard/agents`, `GET /api/v1/dashboard/agents/{agent_id}` |
| `/actions` | `Actions` | `GET /api/v1/dashboard/actions`, `GET /api/v1/dashboard/actions/{action_id}` |
| `/approvals` | `Approvals` (read-only) | `GET /api/v1/dashboard/approvals` |
| `/executions` | `Executions` | `GET /api/v1/dashboard/executions` |
| `/executions/:executionId` | `ExecutionDetails` | `GET /api/v1/dashboard/executions/{execution_id}`, `GET /api/v1/dashboard/executions/{execution_id}/diagnosis` |
| `/recovery` | `Recovery` (read-only) | `GET /api/v1/dashboard/recovery-decisions`, `GET /api/v1/dashboard/recovery-decisions/{decision_id}` |
| `/audit-logs` | `AuditLogs` | `GET /api/v1/dashboard/audit-events` |
| `/settings` | `Settings` (placeholder) | Local session & config info |

Top navigation checks `GET /ready` for initial backend connectivity status and updates connection state dynamically on dashboard API responses.

## 6. Reliability, Safety & Known Limitations

- Every page implements distinct loading, error (never rendered as zero records), empty, and pagination states.
- Failed requests display canonical error `code`, HTTP `status`, and `correlation_id` with a Retry action.
- No fake mutations: Approvals, Recovery Center, and Settings are strictly read-only matching Step 6C.
- No fabricated time-series charts: Overview displays point-in-time action/execution distributions only and notes that historical time-series data is not exposed by `GET /api/v1/dashboard/overview`.
- Client-side `redactSensitive()` provides defense-in-depth redaction on rendered audit metadata on top of backend allowlisting.
- Live refresh is manual (Refresh button); no WebSockets or Redis caching are used.
