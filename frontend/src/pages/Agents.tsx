import { Search } from "lucide-react";
import { useState } from "react";

import { dashboardApi } from "../api/dashboard";
import type { AgentEnvironment, AgentStatus } from "../api/types";
import { DetailDrawer } from "../components/common/DetailDrawer";
import { EmptyState, ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge } from "../components/common/StatusBadge";
import { Pagination } from "../components/tables/Pagination";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp, truncateId } from "../utils/format";

const PAGE_LIMIT = 20;

export function Agents() {
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<AgentStatus | "">("");
  const [environment, setEnvironment] = useState<AgentEnvironment | "">("");
  const [offset, setOffset] = useState(0);
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);

  const listQuery = useDashboardQuery(
    (creds, signal) =>
      dashboardApi.listAgents(
        creds,
        {
          limit: PAGE_LIMIT,
          offset,
          search: search.trim() || undefined,
          status: status || undefined,
          environment: environment || undefined,
        },
        signal,
      ),
    [offset, search, status, environment],
  );

  const detailQuery = useDashboardQuery(
    (creds, signal) =>
      selectedAgentId
        ? dashboardApi.getAgentDetail(creds, selectedAgentId, signal)
        : Promise.resolve(null),
    [selectedAgentId],
  );

  const resetFilters = () => {
    setSearch("");
    setStatus("");
    setEnvironment("");
    setOffset(0);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3 rounded-xl border border-border bg-card p-4">
        <div className="min-w-[200px] flex-1">
          <label htmlFor="agents-search" className="mb-1 block text-xs text-slate-400">
            Search agent name
          </label>
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-500"
              aria-hidden="true"
            />
            <input
              id="agents-search"
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setOffset(0);
              }}
              placeholder="Filter by name…"
              className="w-full rounded-lg border border-border bg-surface py-1.5 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>
        </div>
        <div>
          <label htmlFor="agents-status" className="mb-1 block text-xs text-slate-400">
            Status
          </label>
          <select
            id="agents-status"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value as AgentStatus | "");
              setOffset(0);
            }}
            className="rounded-lg border border-border bg-surface px-3 py-1.5 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All statuses</option>
            <option value="ACTIVE">ACTIVE</option>
            <option value="SUSPENDED">SUSPENDED</option>
            <option value="REVOKED">REVOKED</option>
          </select>
        </div>
        <div>
          <label htmlFor="agents-env" className="mb-1 block text-xs text-slate-400">
            Environment
          </label>
          <select
            id="agents-env"
            value={environment}
            onChange={(e) => {
              setEnvironment(e.target.value as AgentEnvironment | "");
              setOffset(0);
            }}
            className="rounded-lg border border-border bg-surface px-3 py-1.5 text-sm text-slate-100 focus:border-indigo-500 focus:outline-none"
          >
            <option value="">All environments</option>
            <option value="development">development</option>
            <option value="staging">staging</option>
            <option value="production">production</option>
          </select>
        </div>
        <button
          type="button"
          onClick={resetFilters}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-card-hover"
        >
          Clear
        </button>
      </div>

      {listQuery.loading && !listQuery.data ? (
        <LoadingState label="Loading registered agents…" />
      ) : listQuery.error ? (
        <ErrorState error={listQuery.error} onRetry={listQuery.reload} />
      ) : listQuery.data && listQuery.data.items.length === 0 ? (
        <EmptyState
          title="No agents found"
          description="No registered agents match the current filters, or the database has no agents yet."
        />
      ) : (
        listQuery.data && (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Agent</th>
                    <th className="px-4 py-3">Environment</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Agent ID</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {listQuery.data.items.map((agent) => (
                    <tr
                      key={agent.id}
                      className="cursor-pointer transition hover:bg-card-hover"
                      onClick={() => setSelectedAgentId(agent.id)}
                    >
                      <td className="px-4 py-3 font-medium text-slate-100">{agent.name}</td>
                      <td className="px-4 py-3">
                        <StatusBadge value={agent.environment} />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge value={agent.status} />
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-400" title={agent.id}>
                        {truncateId(agent.id)}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {formatTimestamp(agent.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedAgentId(agent.id);
                          }}
                          className="rounded-lg border border-border bg-surface px-2.5 py-1 text-xs font-medium text-indigo-300 hover:bg-indigo-500/10"
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              total={listQuery.data.total}
              limit={listQuery.data.limit}
              offset={listQuery.data.offset}
              onChange={setOffset}
            />
          </div>
        )
      )}

      <DetailDrawer
        open={selectedAgentId !== null}
        title={detailQuery.data?.agent.name ?? "Agent Details"}
        subtitle={selectedAgentId ?? undefined}
        onClose={() => setSelectedAgentId(null)}
      >
        {detailQuery.loading && !detailQuery.data ? (
          <LoadingState label="Loading agent statistics…" />
        ) : detailQuery.error ? (
          <ErrorState error={detailQuery.error} onRetry={detailQuery.reload} />
        ) : (
          detailQuery.data && (
            <div className="space-y-6">
              <div className="grid grid-cols-2 gap-4 rounded-xl border border-border bg-card p-4 text-xs">
                <div>
                  <span className="text-slate-400">Environment</span>
                  <div className="mt-1">
                    <StatusBadge value={detailQuery.data.agent.environment} />
                  </div>
                </div>
                <div>
                  <span className="text-slate-400">Status</span>
                  <div className="mt-1">
                    <StatusBadge value={detailQuery.data.agent.status} />
                  </div>
                </div>
                <div>
                  <span className="text-slate-400">Created</span>
                  <div className="mt-1 font-mono text-slate-200">
                    {formatTimestamp(detailQuery.data.agent.created_at)}
                  </div>
                </div>
                <div>
                  <span className="text-slate-400">Updated</span>
                  <div className="mt-1 font-mono text-slate-200">
                    {formatTimestamp(detailQuery.data.agent.updated_at)}
                  </div>
                </div>
              </div>

              <div>
                <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Per-Agent Statistics
                </h3>
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                  {[
                    ["Total Actions", detailQuery.data.stats.total_actions],
                    ["Awaiting Approval", detailQuery.data.stats.actions_awaiting_approval],
                    ["Escalated Actions", detailQuery.data.stats.actions_escalated],
                    ["Successful Executions", detailQuery.data.stats.successful_executions],
                    ["Failed Executions", detailQuery.data.stats.failed_executions],
                    ["Unknown Executions", detailQuery.data.stats.unknown_executions],
                    ["Pending Recovery", detailQuery.data.stats.pending_recovery_decisions],
                  ].map(([label, val]) => (
                    <div key={String(label)} className="rounded-lg border border-border bg-card p-3">
                      <div className="text-[11px] text-slate-400">{label}</div>
                      <div className="mt-1 font-mono text-xl font-semibold text-slate-100">
                        {val}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )
        )}
      </DetailDrawer>
    </div>
  );
}
