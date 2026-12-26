import { ChevronDown, ChevronRight } from "lucide-react";
import { Fragment, useState } from "react";

import { dashboardApi } from "../api/dashboard";
import type { AuditActorType } from "../api/types";
import { EmptyState, ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge } from "../components/common/StatusBadge";
import { Pagination } from "../components/tables/Pagination";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp, toIsoOrUndefined, truncateId } from "../utils/format";
import { formatSafeJson } from "../utils/redact";

const PAGE_LIMIT = 20;
const ACTOR_TYPES: AuditActorType[] = [
  "AGENT",
  "SYSTEM",
  "HUMAN",
  "POLICY_ENGINE",
  "RECOVERY_ENGINE",
];

export function AuditLogs() {
  const [eventType, setEventType] = useState("");
  const [actorType, setActorType] = useState<AuditActorType | "">("");
  const [actionId, setActionId] = useState("");
  const [executionId, setExecutionId] = useState("");
  const [createdFrom, setCreatedFrom] = useState("");
  const [createdTo, setCreatedTo] = useState("");
  const [offset, setOffset] = useState(0);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [chronological, setChronological] = useState(false);

  const query = useDashboardQuery(
    (creds, signal) =>
      dashboardApi.listAuditEvents(
        creds,
        {
          limit: PAGE_LIMIT,
          offset,
          event_type: eventType.trim() || undefined,
          actor_type: actorType || undefined,
          action_id: actionId.trim() || undefined,
          execution_id: executionId.trim() || undefined,
          created_from: toIsoOrUndefined(createdFrom),
          created_to: toIsoOrUndefined(createdTo),
        },
        signal,
      ),
    [offset, eventType, actorType, actionId, executionId, createdFrom, createdTo],
  );

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 rounded-xl border border-border bg-card p-4 sm:grid-cols-2 lg:grid-cols-6">
        <input
          type="text"
          aria-label="Filter by event type"
          placeholder="Event type"
          value={eventType}
          onChange={(e) => {
            setEventType(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
        />
        <select
          aria-label="Filter by actor type"
          value={actorType}
          onChange={(e) => {
            setActorType(e.target.value as AuditActorType | "");
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        >
          <option value="">All actor types</option>
          {ACTOR_TYPES.map((actor) => (
            <option key={actor} value={actor}>
              {actor}
            </option>
          ))}
        </select>
        <input
          type="text"
          aria-label="Filter by action ID"
          placeholder="Action UUID"
          value={actionId}
          onChange={(e) => {
            setActionId(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
        />
        <input
          type="text"
          aria-label="Filter by execution ID"
          placeholder="Execution UUID"
          value={executionId}
          onChange={(e) => {
            setExecutionId(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
        />
        <input
          type="datetime-local"
          aria-label="Created from"
          value={createdFrom}
          onChange={(e) => {
            setCreatedFrom(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-2.5 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        />
        <div className="flex gap-2">
          <input
            type="datetime-local"
            aria-label="Created to"
            value={createdTo}
            onChange={(e) => {
              setCreatedTo(e.target.value);
              setOffset(0);
            }}
            className="min-w-0 flex-1 rounded-lg border border-border bg-surface px-2.5 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => {
              setEventType("");
              setActorType("");
              setActionId("");
              setExecutionId("");
              setCreatedFrom("");
              setCreatedTo("");
              setOffset(0);
            }}
            className="rounded-lg border border-border bg-surface px-2.5 py-1.5 text-xs text-slate-300 hover:bg-card-hover"
          >
            Clear
          </button>
        </div>
      </div>

      {query.data && query.data.items.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
          <span>
            Showing {query.data.items.length} of {query.data.total} events (
            {chronological ? "oldest first on page" : "newest first from API"}).
          </span>
          <button
            type="button"
            onClick={() => setChronological((prev) => !prev)}
            className="rounded-lg border border-border bg-card px-2.5 py-1 text-xs text-slate-200 hover:bg-card-hover"
          >
            Sort: {chronological ? "Chronological (ASC)" : "Newest first (DESC)"}
          </button>
        </div>
      )}

      {query.loading && !query.data ? (
        <LoadingState label="Loading audit logs…" />
      ) : query.error ? (
        <ErrorState error={query.error} onRetry={query.reload} />
      ) : query.data && query.data.items.length === 0 ? (
        <EmptyState
          title="No audit events found"
          description="No append-only audit events match the current filters."
        />
      ) : (
        query.data && (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="w-8 px-3 py-3" aria-label="Expand metadata" />
                    <th className="px-4 py-3">Scope</th>
                    <th className="px-4 py-3">Event Type</th>
                    <th className="px-4 py-3">Actor</th>
                    <th className="px-4 py-3">Action ID</th>
                    <th className="px-4 py-3">Execution ID</th>
                    <th className="px-4 py-3">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {(chronological
                    ? [...query.data.items].sort((a, b) => {
                        const ta = Date.parse(a.created_at);
                        const tb = Date.parse(b.created_at);
                        if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) {
                          return ta - tb;
                        }
                        return a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id);
                      })
                    : query.data.items
                  ).map((ev) => {
                    const isOpen = expandedId === ev.id;
                    const scope = ev.execution_id ? "EXECUTION" : "ACTION";
                    return (
                      <Fragment key={ev.id}>
                        <tr
                          className="cursor-pointer transition hover:bg-card-hover"
                          onClick={() => setExpandedId(isOpen ? null : ev.id)}
                        >
                          <td className="px-3 py-3 text-slate-400">
                            {isOpen ? (
                              <ChevronDown className="h-4 w-4" aria-hidden="true" />
                            ) : (
                              <ChevronRight className="h-4 w-4" aria-hidden="true" />
                            )}
                          </td>
                          <td className="px-4 py-3">
                            <StatusBadge tone={scope === "ACTION" ? "indigo" : "sky"} showDot={false}>
                              {scope}
                            </StatusBadge>
                          </td>
                          <td className="px-4 py-3 font-mono text-indigo-300">{ev.event_type}</td>
                          <td className="px-4 py-3">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <StatusBadge value={ev.actor_type} showDot={false} tone="slate" />
                              {ev.actor_id && (
                                <span className="font-mono text-slate-300">{ev.actor_id}</span>
                              )}
                            </div>
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-400" title={ev.action_id ?? ""}>
                            {truncateId(ev.action_id)}
                          </td>
                          <td
                            className="px-4 py-3 font-mono text-slate-400"
                            title={ev.execution_id ?? ""}
                          >
                            {truncateId(ev.execution_id)}
                          </td>
                          <td className="px-4 py-3 text-slate-400">
                            {formatTimestamp(ev.created_at)}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="bg-surface/80">
                            <td colSpan={7} className="px-6 py-4">
                              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                                Sanitized Metadata
                              </div>
                              <pre className="overflow-x-auto rounded-lg border border-border bg-canvas p-3 font-mono text-[11px] text-slate-200">
                                {formatSafeJson(ev.event_data)}
                              </pre>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pagination
              total={query.data.total}
              limit={query.data.limit}
              offset={query.data.offset}
              onChange={setOffset}
            />
          </div>
        )
      )}
    </div>
  );
}
