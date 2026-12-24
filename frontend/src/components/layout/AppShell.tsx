import {
  Activity,
  Bot,
  CheckCircle2,
  FileSearch,
  LayoutDashboard,
  LifeBuoy,
  LogOut,
  Menu,
  RefreshCw,
  Settings,
  ShieldCheck,
  X,
  Zap,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";

import { dashboardApi } from "../../api/dashboard";
import { useAuth, type ConnectionState } from "../../hooks/useAuth";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/agents", label: "Agents", icon: Bot },
  { to: "/actions", label: "Actions", icon: Zap },
  { to: "/approvals", label: "Approvals", icon: CheckCircle2 },
  { to: "/executions", label: "Executions", icon: Activity },
  { to: "/recovery", label: "Recovery Center", icon: LifeBuoy },
  { to: "/audit-logs", label: "Audit Logs", icon: FileSearch },
  { to: "/settings", label: "Settings", icon: Settings },
];

const ROUTE_TITLES: Record<string, string> = {
  "/": "Overview",
  "/agents": "Agents",
  "/actions": "Actions",
  "/approvals": "Approvals",
  "/executions": "Executions",
  "/recovery": "Recovery Center",
  "/audit-logs": "Audit Logs",
  "/settings": "Settings",
};

const CONNECTION_META: Record<ConnectionState, { label: string; dot: string; text: string }> = {
  checking: { label: "Checking backend", dot: "bg-slate-400", text: "text-slate-300" },
  connected: { label: "Backend connected", dot: "bg-emerald-400", text: "text-emerald-300" },
  degraded: { label: "Backend degraded", dot: "bg-amber-400", text: "text-amber-300" },
  offline: { label: "Backend unavailable", dot: "bg-red-400", text: "text-red-300" },
  unconfigured: { label: "Reviewer auth unconfigured", dot: "bg-red-400", text: "text-red-300" },
};

export function AppShell({ children }: { children: ReactNode }) {
  const { credentials, connectionState, setConnectionState, logout, triggerRefresh } = useAuth();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const isExecDetail = /^\/executions\/[^/]+$/.test(location.pathname);
  const pageTitle = isExecDetail
    ? "Execution Details"
    : (ROUTE_TITLES[location.pathname] ?? "Dashboard");

  useEffect(() => {
    const controller = new AbortController();
    dashboardApi
      .getReady(controller.signal)
      .then(() => {
        setConnectionState("connected");
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setConnectionState("offline");
        }
      });
    return () => controller.abort();
  }, [setConnectionState]);

  const connMeta = CONNECTION_META[connectionState];

  return (
    <div className="flex min-h-screen bg-canvas text-slate-100">
      {/* Mobile drawer backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-border bg-surface transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-border px-5">
          <Link to="/" className="flex items-center gap-2.5" onClick={() => setSidebarOpen(false)}>
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-indigo-500/40 bg-indigo-500/15 text-indigo-300">
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-slate-100">AgentGuard</div>
              <div className="text-[10px] uppercase tracking-widest text-slate-400">
                Safety Control Plane
              </div>
            </div>
          </Link>
          <button
            type="button"
            className="rounded-lg p-1 text-slate-400 hover:text-slate-100 lg:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  isActive
                    ? "border border-indigo-500/30 bg-indigo-500/15 text-indigo-200"
                    : "border border-transparent text-slate-400 hover:bg-card hover:text-slate-100"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-border p-4">
          <div className="rounded-lg border border-border bg-card p-3">
            <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
              Reviewer Session
            </div>
            <div className="mt-1 truncate font-mono text-xs text-slate-200">
              {credentials?.reviewerId ?? "—"}
            </div>
            <button
              type="button"
              onClick={() => logout()}
              className="mt-3 inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-border bg-surface px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-200"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              Sign out
            </button>
          </div>
        </div>
      </aside>

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-4 border-b border-border bg-surface/95 px-4 backdrop-blur lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="rounded-lg border border-border p-1.5 text-slate-300 hover:bg-card lg:hidden"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="min-w-0">
              <nav className="flex items-center gap-1.5 text-[11px] text-slate-400" aria-label="Breadcrumb">
                <Link to="/" className="hover:text-slate-200">
                  AgentGuard
                </Link>
                <span>/</span>
                {isExecDetail ? (
                  <>
                    <Link to="/executions" className="hover:text-slate-200">
                      Executions
                    </Link>
                    <span>/</span>
                    <span className="truncate text-slate-200">Details</span>
                  </>
                ) : (
                  <span className="truncate text-slate-200">{pageTitle}</span>
                )}
              </nav>
              <h1 className="truncate text-base font-semibold text-slate-100">{pageTitle}</h1>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <div
              className="hidden items-center gap-2 rounded-full border border-border bg-card px-3 py-1 text-xs md:flex"
              aria-live="polite"
            >
              <span className={`h-2 w-2 rounded-full ${connMeta.dot}`} aria-hidden="true" />
              <span className={connMeta.text}>{connMeta.label}</span>
            </div>
            <button
              type="button"
              onClick={triggerRefresh}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-card-hover"
              aria-label="Refresh current view"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">Refresh</span>
            </button>
            <div className="hidden rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 font-mono text-xs text-indigo-200 sm:block">
              {credentials?.reviewerId}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6">{children}</main>
      </div>
    </div>
  );
}
