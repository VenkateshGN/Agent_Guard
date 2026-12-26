import { useState } from "react";
import { Link } from "react-router-dom";

import { dashboardApi } from "../api/dashboard";
import type { ExecutionState } from "../api/types";
import { OutcomeSemanticsLegend } from "../components/common/LifecycleTimeline";
import { EmptyState, ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge } from "../components/common/StatusBadge";
import { Pagination } from "../components/tables/Pagination";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp, toIsoOrUndefined, truncateId } from "../utils/format";

const PAGE_LIMIT = 20;
const EXECUTION_STATES: ExecutionState[] = [
  "CREATED",
  "EXECUTING",
  "SUCCEEDED",
  "FAILED",
  "UNKNOWN",
  "RECONCILING",
  "RECOVERY_PENDING",
  "ESCALATED",
];

export function Executions() {
  const [status, setStatus] = useState<ExecutionState | "">("");
  const [agentId, setAgentId] = useState("");
  const [actionId, setActionId] = useState("");
  const [createdFrom, setCreatedFrom] = useState("");
  const [createdTo, setCreatedTo] = useState("");
  const [offset, setOffset] = useState(0);

  const query = useDashboardQuery(
    (creds, signal) =>
      dashboardApi.listExecutions(
        creds,
        {
          limit: PAGE_LIMIT,
          offset,
          status: status || undefined,
          agent_id: agentId.trim() || undefined,
          action_id: actionId.trim() || undefined,
          created_from: toIsoOrUndefined(createdFrom),
          created_to: toIsoOrUndefined(createdTo),
        },
        signal,
      ),
    [offset, status, agentId, actionId, createdFrom, createdTo],
  );

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 rounded-xl border border-border bg-card p-4 sm:grid-cols-2 lg:grid-cols-5">
        <select
          aria-label="Filter by execution status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ExecutionState | "");
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        >
          <option value="">All statuses</option>
          {EXECUTION_STATES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <input
          type="text"
          aria-label="Filter by agent ID"
          placeholder="Agent UUID"
          value={agentId}
          onChange={(e) => {
            setAgentId(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
        />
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
              setAgentId("");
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
        <LoadingState label="Loading executions…" />
      ) : query.error ? (
        <ErrorState error={query.error} onRetry={query.reload} />
      ) : query.data && query.data.items.length === 0 ? (
        <EmptyState
          title="No executions found"
          description="No logical executions match the current filters."
        />
      ) : (
        query.data && (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Execution ID</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Attempts</th>
                    <th className="px-4 py-3">Verification</th>
                    <th className="px-4 py-3">Completed</th>
                    <th className="px-4 py-3 text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {query.data.items.map((ex) => (
                    <tr key={ex.id} className="hover:bg-card-hover">
                      <td className="px-4 py-3 font-mono text-xs text-slate-200" title={ex.id}>
                        {truncateId(ex.id)}
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge value={ex.status} />
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-200">
                        {ex.attempt_count}
                      </td>
                      <td className="px-4 py-3">
                        {ex.verified_at ? (
                          <StatusBadge value="VERIFIED" />
                        ) : ex.status === "SUCCEEDED" ? (
                          <StatusBadge value="UNVERIFIED" />
                        ) : (
                          <span className="text-xs text-slate-500">See detail</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {formatTimestamp(ex.completed_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          to={`/executions/${ex.id}`}
                          className="rounded-lg border border-border bg-surface px-2.5 py-1 text-xs font-medium text-indigo-300 hover:bg-indigo-500/10"
                        >
                          Details
                        </Link>
                      </td>
                    </tr>
                  ))}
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

      <OutcomeSemanticsLegend />
    </div>
  );
}
