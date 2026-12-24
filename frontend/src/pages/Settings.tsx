import { Lock, Server, ShieldAlert } from "lucide-react";

import { getApiBaseUrl } from "../api/client";
import { useAuth } from "../hooks/useAuth";

export function Settings() {
  const { credentials, connectionState, logout } = useAuth();
  const baseUrl = getApiBaseUrl() || "(same-origin / Vite proxy)";

  return (
    <div className="max-w-3xl space-y-5">
      <div className="rounded-xl border border-border bg-card p-5">
        <div className="mb-3 flex items-center gap-2">
          <Server className="h-4 w-4 text-indigo-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">Backend Connection</h2>
        </div>
        <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
          <div className="rounded-lg border border-border bg-surface p-3">
            <dt className="text-slate-400">Configured API Base URL</dt>
            <dd className="mt-1 font-mono text-slate-200">{baseUrl}</dd>
          </div>
          <div className="rounded-lg border border-border bg-surface p-3">
            <dt className="text-slate-400">Connection Status</dt>
            <dd className="mt-1 font-mono uppercase text-slate-200">{connectionState}</dd>
          </div>
        </dl>
      </div>

      <div className="rounded-xl border border-border bg-card p-5">
        <div className="mb-3 flex items-center gap-2">
          <Lock className="h-4 w-4 text-indigo-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-100">Reviewer Session</h2>
        </div>
        <p className="text-xs text-slate-300">
          Signed in as{" "}
          <span className="font-mono text-indigo-300">{credentials?.reviewerId ?? "—"}</span>.
          Reviewer credentials are stored strictly in memory for the current browser tab.
        </p>
        <button
          type="button"
          onClick={() => logout()}
          className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-1.5 text-xs font-medium text-red-200 hover:bg-red-500/20"
        >
          Clear session &amp; sign out
        </button>
      </div>

      <div className="flex items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/5 p-4 text-xs text-amber-100/90">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
        <div>
          <h3 className="font-semibold text-amber-200">Settings Placeholder &amp; MVP Notice</h3>
          <p className="mt-1 leading-relaxed">
            Policy editing, user management, and RBAC settings are not exposed by the read-only
            Step 6C dashboard backend. Authentication currently relies on shared server-side{" "}
            <code>REVIEWER_API_KEY</code> validation with caller-asserted <code>X-Reviewer-ID</code>
            .
          </p>
        </div>
      </div>
    </div>
  );
}
