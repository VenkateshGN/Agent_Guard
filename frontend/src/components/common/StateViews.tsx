import { AlertTriangle, Inbox, Loader2, RefreshCw, ShieldAlert } from "lucide-react";

import { ApiError } from "../../api/client";

export function LoadingState({ label = "Loading data…" }: { label?: string }) {
  return (
    <div
      className="flex min-h-[220px] flex-col items-center justify-center gap-3 rounded-xl border border-border bg-card p-8 text-slate-400"
      role="status"
      aria-live="polite"
    >
      <Loader2 className="h-6 w-6 animate-spin text-indigo-400" />
      <span className="text-sm">{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="flex min-h-[200px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-border bg-card/60 p-8 text-center">
      <Inbox className="h-8 w-8 text-slate-500" />
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="max-w-md text-xs text-slate-400">{description}</p>
    </div>
  );
}

export function ErrorState({
  error,
  onRetry,
  title = "Unable to load data",
}: {
  error: unknown;
  onRetry?: () => void;
  title?: string;
}) {
  const isApiErr = error instanceof ApiError;
  const code = isApiErr ? error.code : "UNEXPECTED_ERROR";
  const message = isApiErr
    ? error.message
    : "An unexpected error occurred while fetching data from AgentGuard.";
  const correlationId = isApiErr ? error.correlationId : null;
  const isAuthOrConfig = isApiErr && (error.kind === "auth" || error.kind === "config");

  return (
    <div
      className="flex flex-col gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-5 text-red-100"
      role="alert"
    >
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          {isAuthOrConfig ? (
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          ) : (
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          )}
          <div>
            <h3 className="text-sm font-semibold text-red-200">{title}</h3>
            <p className="mt-1 text-xs text-red-100/90">{message}</p>
            <div className="mt-2 flex flex-wrap gap-3 font-mono text-[11px] text-red-200/75">
              <span>code: {code}</span>
              {isApiErr && error.status !== null && <span>status: {error.status}</span>}
              {correlationId && <span>correlation_id: {correlationId}</span>}
            </div>
          </div>
        </div>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-red-400/30 bg-red-500/20 px-3 py-1.5 text-xs font-medium text-red-100 transition hover:bg-red-500/30"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </button>
        )}
      </div>
    </div>
  );
}
