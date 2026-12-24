import { Info } from "lucide-react";
import { useState } from "react";

import { dashboardApi } from "../api/dashboard";
import type { ApprovalStatus } from "../api/types";
import { EmptyState, ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge } from "../components/common/StatusBadge";
import { Pagination } from "../components/tables/Pagination";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp, isExpired, toIsoOrUndefined, truncateId } from "../utils/format";

const PAGE_LIMIT = 20;
const APPROVAL_STATUSES: ApprovalStatus[] = [
  "PENDING",
  "APPROVED",
  "REJECTED",
  "EXPIRED",
  "CANCELLED",
];

export function Approvals() {
  const [status, setStatus] = useState<ApprovalStatus | "">("");
  const [actionId, setActionId] = useState("");
  const [createdFrom, setCreatedFrom] = useState("");
  const [createdTo, setCreatedTo] = useState("");
  const [offset, setOffset] = useState(0);

  const query = useDashboardQuery(
    (creds, signal) =>
      dashboardApi.listApprovals(
        creds,
        {
          limit: PAGE_LIMIT,
          offset,
          status: status || undefined,
          action_id: actionId.trim() || undefined,
          created_from: toIsoOrUndefined(createdFrom),
          created_to: toIsoOrUndefined(createdTo),
        },
        signal,
      ),
    [offset, status, actionId, createdFrom, createdTo],
  );

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2.5 rounded-xl border border-border bg-card/70 p-3.5 text-xs text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
        <span>
          <strong className="text-slate-100">Read-only monitoring view:</strong> The dashboard
          backend exposes <code>GET /api/v1/dashboard/approvals</code> for observability only.
          Approve/reject decisions must be executed through the dedicated approval API.
        </span>
      </div>

      <div className="grid grid-cols-1 gap-3 rounded-xl border border-border bg-card p-4 sm:grid-cols-2 lg:grid-cols-4">
        <select
          aria-label="Filter by approval status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ApprovalStatus | "");
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        >
          <option value="">All statuses</option>
          {APPROVAL_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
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
              setStatus("");
              setActionId("");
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

      {query.loading && !query.data ? (
        <LoadingState label="Loading approvals…" />
      ) : query.error ? (
        <ErrorState error={query.error} onRetry={query.reload} />
      ) : query.data && query.data.items.length === 0 ? (
        <EmptyState
          title="No approvals found"
          description="No human approval requests match the current filters."
        />
      ) : (
        query.data && (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Approval ID</th>
                    <th className="px-4 py-3">Action ID</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3">Expires</th>
                    <th className="px-4 py-3">Decided</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {query.data.items.map((row) => {
                    const pastDue = row.status === "PENDING" && isExpired(row.expires_at);
                    return (
                      <tr key={row.id} className="hover:bg-card-hover">
                        <td className="px-4 py-3 font-mono text-xs text-slate-300" title={row.id}>
                          {truncateId(row.id)}
                        </td>
                        <td
                          className="px-4 py-3 font-mono text-xs text-indigo-300"
                          title={row.action_id}
                        >
                          {truncateId(row.action_id)}
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge value={row.status} />
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-400">
                          {formatTimestamp(row.created_at)}
                        </td>
                        <td
                          className={`px-4 py-3 text-xs ${pastDue ? "font-medium text-amber-300" : "text-slate-400"}`}
                        >
                          {formatTimestamp(row.expires_at)}
                          {pastDue && " (past due)"}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-400">
                          {formatTimestamp(row.decided_at)}
                        </td>
                      </tr>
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
