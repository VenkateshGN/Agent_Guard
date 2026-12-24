import { useState } from "react";
import { Link } from "react-router-dom";

import { dashboardApi } from "../api/dashboard";
import type { ActionState } from "../api/types";
import { DetailDrawer } from "../components/common/DetailDrawer";
import { EmptyState, ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge } from "../components/common/StatusBadge";
import { Pagination } from "../components/tables/Pagination";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp, toIsoOrUndefined, truncateId } from "../utils/format";

const PAGE_LIMIT = 20;
const ACTION_STATUSES: ActionState[] = [
  "RECEIVED",
  "VALIDATING",
  "REJECTED",
  "AWAITING_APPROVAL",
  "APPROVED",
  "EXECUTING",
  "COMPLETED",
  "FAILED",
  "ESCALATED",
];

export function Actions() {
  const [agentId, setAgentId] = useState("");
  const [actionType, setActionType] = useState("");
  const [status, setStatus] = useState<ActionState | "">("");
  const [correlationId, setCorrelationId] = useState("");
  const [createdFrom, setCreatedFrom] = useState("");
  const [createdTo, setCreatedTo] = useState("");
  const [offset, setOffset] = useState(0);
  const [selectedActionId, setSelectedActionId] = useState<string | null>(null);

  const listQuery = useDashboardQuery(
    (creds, signal) =>
      dashboardApi.listActions(
        creds,
        {
          limit: PAGE_LIMIT,
          offset,
          agent_id: agentId.trim() || undefined,
          action_type: actionType.trim() || undefined,
          status: status || undefined,
          correlation_id: correlationId.trim() || undefined,
          created_from: toIsoOrUndefined(createdFrom),
          created_to: toIsoOrUndefined(createdTo),
        },
        signal,
      ),
    [offset, agentId, actionType, status, correlationId, createdFrom, createdTo],
  );

  const detailQuery = useDashboardQuery(
    (creds, signal) =>
      selectedActionId
        ? dashboardApi.getActionDetail(creds, selectedActionId, signal)
        : Promise.resolve(null),
    [selectedActionId],
  );

  const clearFilters = () => {
    setAgentId("");
    setActionType("");
    setStatus("");
    setCorrelationId("");
    setCreatedFrom("");
    setCreatedTo("");
    setOffset(0);
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 rounded-xl border border-border bg-card p-4 sm:grid-cols-2 lg:grid-cols-6">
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
          aria-label="Filter by action type"
          placeholder="Action type"
          value={actionType}
          onChange={(e) => {
            setActionType(e.target.value);
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
        />
        <select
          aria-label="Filter by action status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ActionState | "");
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        >
          <option value="">All statuses</option>
          {ACTION_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <input
          type="text"
          aria-label="Filter by correlation ID"
          placeholder="Correlation ID"
          value={correlationId}
          onChange={(e) => {
            setCorrelationId(e.target.value);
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
            onClick={clearFilters}
            className="rounded-lg border border-border bg-surface px-2.5 py-1.5 text-xs text-slate-300 hover:bg-card-hover"
          >
            Clear
          </button>
        </div>
      </div>

      {listQuery.loading && !listQuery.data ? (
        <LoadingState label="Loading actions…" />
      ) : listQuery.error ? (
        <ErrorState error={listQuery.error} onRetry={listQuery.reload} />
      ) : listQuery.data && listQuery.data.items.length === 0 ? (
        <EmptyState
          title="No actions found"
          description="No submitted actions match the current filters."
        />
      ) : (
        listQuery.data && (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Action Type</th>
                    <th className="px-4 py-3">Agent</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Correlation ID</th>
                    <th className="px-4 py-3">Created</th>
                    <th className="px-4 py-3 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {listQuery.data.items.map((item) => (
                    <tr
                      key={item.id}
                      className="cursor-pointer transition hover:bg-card-hover"
                      onClick={() => setSelectedActionId(item.id)}
                    >
                      <td className="px-4 py-3">
                        <div className="font-mono text-xs text-indigo-300">{item.action_type}</div>
                        <div className="text-xs text-slate-400">{item.name}</div>
                      </td>
                      <td className="px-4 py-3 text-slate-200">{item.agent_name}</td>
                      <td className="px-4 py-3">
                        <StatusBadge value={item.status} />
                      </td>
                      <td
                        className="px-4 py-3 font-mono text-xs text-slate-400"
                        title={item.correlation_id}
                      >
                        {truncateId(item.correlation_id, 10, 6)}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        {formatTimestamp(item.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedActionId(item.id);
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
        open={selectedActionId !== null}
        title={detailQuery.data?.action.name ?? "Action Details"}
        subtitle={selectedActionId ?? undefined}
        onClose={() => setSelectedActionId(null)}
      >
        {detailQuery.loading && !detailQuery.data ? (
          <LoadingState label="Loading action detail…" />
        ) : detailQuery.error ? (
          <ErrorState error={detailQuery.error} onRetry={detailQuery.reload} />
        ) : (
          detailQuery.data && (
            <div className="space-y-5 text-xs">
              <div className="grid grid-cols-2 gap-4 rounded-xl border border-border bg-card p-4">
                <div>
                  <div className="text-slate-400">Action Type</div>
                  <div className="mt-1 font-mono text-indigo-300">
                    {detailQuery.data.action.action_type}
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Evaluation Status</div>
                  <div className="mt-1">
                    <StatusBadge value={detailQuery.data.evaluation_status} />
                  </div>
                </div>
                <div>
                  <div className="text-slate-400">Agent</div>
                  <div className="mt-1 text-slate-200">{detailQuery.data.action.agent_name}</div>
                </div>
                <div>
                  <div className="text-slate-400">Correlation ID</div>
                  <div className="mt-1 break-all font-mono text-slate-300">
                    {detailQuery.data.action.correlation_id}
                  </div>
                </div>
                {detailQuery.data.description && (
                  <div className="col-span-2">
                    <div className="text-slate-400">Description</div>
                    <p className="mt-1 text-slate-200">{detailQuery.data.description}</p>
                  </div>
                )}
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-border bg-card p-4">
                  <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Policy Summary
                  </h3>
                  {detailQuery.data.policy ? (
                    <dl className="space-y-1.5">
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Decision</dt>
                        <dd>
                          <StatusBadge value={detailQuery.data.policy.final_effect} />
                        </dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Reason Code</dt>
                        <dd className="font-mono text-slate-200">
                          {detailQuery.data.policy.reason_code ?? "—"}
                        </dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Policy Version</dt>
                        <dd className="font-mono text-slate-200">
                          {detailQuery.data.policy.winning_policy_version ?? "—"}
                        </dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Evaluated Policies</dt>
                        <dd className="font-mono text-slate-200">
                          {detailQuery.data.policy.evaluated_policy_count ?? "—"}
                        </dd>
                      </div>
                    </dl>
                  ) : (
                    <p className="text-slate-500">Not evaluated yet.</p>
                  )}
                </div>

                <div className="rounded-xl border border-border bg-card p-4">
                  <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Risk Assessment
                  </h3>
                  {detailQuery.data.risk_assessment ? (
                    <dl className="space-y-1.5">
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Risk Level</dt>
                        <dd>
                          <StatusBadge value={detailQuery.data.risk_assessment.risk_level} />
                        </dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Risk Score</dt>
                        <dd className="font-mono text-base font-semibold text-slate-100">
                          {detailQuery.data.risk_assessment.risk_score} / 100
                        </dd>
                      </div>
                      <div className="flex justify-between">
                        <dt className="text-slate-400">Policy Version</dt>
                        <dd className="font-mono text-slate-200">
                          {detailQuery.data.risk_assessment.evaluated_policy_version ?? "—"}
                        </dd>
                      </div>
                    </dl>
                  ) : (
                    <p className="text-slate-500">No risk assessment recorded.</p>
                  )}
                </div>
              </div>

              {detailQuery.data.approval && (
                <div className="rounded-xl border border-border bg-card p-4">
                  <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Approval
                  </h3>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <StatusBadge value={detailQuery.data.approval.status} />
                    <span className="font-mono text-slate-400">
                      expires: {formatTimestamp(detailQuery.data.approval.expires_at)}
                    </span>
                  </div>
                </div>
              )}

              {detailQuery.data.execution && (
                <div className="flex items-center justify-between rounded-xl border border-border bg-card p-4">
                  <div>
                    <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Execution
                    </h3>
                    <div className="mt-1 flex items-center gap-2">
                      <StatusBadge value={detailQuery.data.execution.status} />
                      <span className="font-mono text-slate-400">
                        attempts: {detailQuery.data.execution.attempt_count}
                      </span>
                    </div>
                  </div>
                  <Link
                    to={`/executions/${detailQuery.data.execution.id}`}
                    className="rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1.5 font-medium text-indigo-200 hover:bg-indigo-500/25"
                  >
                    Open execution
                  </Link>
                </div>
              )}

              <div>
                <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Recent Audit Events ({detailQuery.data.audit_events.length})
                </h3>
                {detailQuery.data.audit_events.length === 0 ? (
                  <p className="text-slate-500">No audit events recorded.</p>
                ) : (
                  <ul className="divide-y divide-border rounded-xl border border-border bg-card">
                    {detailQuery.data.audit_events.map((ev) => (
                      <li key={ev.id} className="flex items-center justify-between gap-2 px-3 py-2">
                        <div>
                          <div className="font-mono text-slate-200">{ev.event_type}</div>
                          <div className="text-[11px] text-slate-400">
                            {ev.actor_type} {ev.actor_id ? `· ${ev.actor_id}` : ""}
                          </div>
                        </div>
                        <span className="text-[11px] text-slate-500">
                          {formatTimestamp(ev.created_at)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )
        )}
      </DetailDrawer>
    </div>
  );
}
