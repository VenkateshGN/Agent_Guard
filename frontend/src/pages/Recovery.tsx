import {
  AlertOctagon,
  Clock,
  GitCompare,
  Info,
  MinusCircle,
  RefreshCw,
  Undo2,
  type LucideIcon,
} from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { dashboardApi } from "../api/dashboard";
import type { RecoveryAction, RecoveryDecisionStatus } from "../api/types";
import { DetailDrawer } from "../components/common/DetailDrawer";
import { EmptyState, ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge, type BadgeTone } from "../components/common/StatusBadge";
import { Pagination } from "../components/tables/Pagination";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp, toIsoOrUndefined, truncateId } from "../utils/format";
import { redactSensitiveText } from "../utils/redact";

const PAGE_LIMIT = 20;

const RECOVERY_META: Record<
  RecoveryAction,
  { icon: LucideIcon; tone: BadgeTone; label: string }
> = {
  RETRY: { icon: RefreshCw, tone: "sky", label: "RETRY" },
  RECONCILE: { icon: GitCompare, tone: "indigo", label: "RECONCILE" },
  COMPENSATE: { icon: Undo2, tone: "purple", label: "COMPENSATE" },
  WAIT: { icon: Clock, tone: "amber", label: "WAIT" },
  ESCALATE: { icon: AlertOctagon, tone: "red", label: "ESCALATE" },
  NO_ACTION: { icon: MinusCircle, tone: "slate", label: "NO_ACTION" },
};

const RECOVERY_ACTIONS: RecoveryAction[] = [
  "RETRY",
  "RECONCILE",
  "COMPENSATE",
  "WAIT",
  "ESCALATE",
  "NO_ACTION",
];
const DECISION_STATUSES: RecoveryDecisionStatus[] = [
  "PENDING",
  "APPROVED",
  "EXECUTED",
  "DENIED",
  "CANCELLED",
];

function RecoveryActionBadge({ action }: { action: RecoveryAction }) {
  const meta = RECOVERY_META[action];
  const Icon = meta.icon;
  return (
    <StatusBadge tone={meta.tone} showDot={false}>
      <Icon className="h-3 w-3" aria-hidden="true" />
      {meta.label}
    </StatusBadge>
  );
}

export function Recovery() {
  const [recoveryAction, setRecoveryAction] = useState<RecoveryAction | "">("");
  const [status, setStatus] = useState<RecoveryDecisionStatus | "">("");
  const [executionId, setExecutionId] = useState("");
  const [createdFrom, setCreatedFrom] = useState("");
  const [createdTo, setCreatedTo] = useState("");
  const [offset, setOffset] = useState(0);
  const [selectedDecisionId, setSelectedDecisionId] = useState<string | null>(null);

  const listQuery = useDashboardQuery(
    (creds, signal) =>
      dashboardApi.listRecoveryDecisions(
        creds,
        {
          limit: PAGE_LIMIT,
          offset,
          recovery_action: recoveryAction || undefined,
          status: status || undefined,
          execution_id: executionId.trim() || undefined,
          created_from: toIsoOrUndefined(createdFrom),
          created_to: toIsoOrUndefined(createdTo),
        },
        signal,
      ),
    [offset, recoveryAction, status, executionId, createdFrom, createdTo],
  );

  const detailQuery = useDashboardQuery(
    (creds, signal) =>
      selectedDecisionId
        ? dashboardApi.getRecoveryDecisionDetail(creds, selectedDecisionId, signal)
        : Promise.resolve(null),
    [selectedDecisionId],
  );

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2.5 rounded-xl border border-border bg-card/70 p-3.5 text-xs text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
        <span>
          <strong className="text-slate-100">Read-only Recovery Center:</strong> Displays recovery
          decisions from <code>/api/v1/dashboard/recovery-decisions</code>. Approving, denying,
          cancelling, or executing decisions requires authorized reviewer backend workflows.
        </span>
      </div>

      {/* Quick legend distinguishing all 6 recovery actions */}
      <div className="flex flex-wrap gap-2">
        {RECOVERY_ACTIONS.map((action) => (
          <button
            key={action}
            type="button"
            onClick={() => {
              setRecoveryAction((prev) => (prev === action ? "" : action));
              setOffset(0);
            }}
            className={`rounded-full transition ${
              recoveryAction === action ? "ring-2 ring-indigo-500" : "opacity-85 hover:opacity-100"
            }`}
          >
            <RecoveryActionBadge action={action} />
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-3 rounded-xl border border-border bg-card p-4 sm:grid-cols-2 lg:grid-cols-5">
        <select
          aria-label="Filter by recovery action"
          value={recoveryAction}
          onChange={(e) => {
            setRecoveryAction(e.target.value as RecoveryAction | "");
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        >
          <option value="">All recovery actions</option>
          {RECOVERY_ACTIONS.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by decision status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as RecoveryDecisionStatus | "");
            setOffset(0);
          }}
          className="rounded-lg border border-border bg-surface px-3 py-1.5 text-xs text-slate-100 focus:border-indigo-500 focus:outline-none"
        >
          <option value="">All statuses</option>
          {DECISION_STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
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
              setRecoveryAction("");
              setStatus("");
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

      {listQuery.loading && !listQuery.data ? (
        <LoadingState label="Loading recovery decisions…" />
      ) : listQuery.error ? (
        <ErrorState error={listQuery.error} onRetry={listQuery.reload} />
      ) : listQuery.data && listQuery.data.items.length === 0 ? (
        <EmptyState
          title="No recovery decisions found"
          description="No recovery decisions match the current filters."
        />
      ) : (
        listQuery.data && (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-border bg-surface text-xs uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Action</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3">Reason</th>
                    <th className="px-4 py-3">Execution</th>
                    <th className="px-4 py-3">Created / Decided</th>
                    <th className="px-4 py-3 text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {listQuery.data.items.map((dec) => (
                    <tr
                      key={dec.id}
                      className="cursor-pointer transition hover:bg-card-hover"
                      onClick={() => setSelectedDecisionId(dec.id)}
                    >
                      <td className="px-4 py-3">
                        <RecoveryActionBadge action={dec.recovery_action} />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge value={dec.status} />
                      </td>
                      <td className="max-w-xs truncate px-4 py-3 text-xs text-slate-200">
                        {redactSensitiveText(dec.reason)}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">
                        <Link
                          to={`/executions/${dec.execution_id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="text-indigo-300 hover:underline"
                        >
                          {truncateId(dec.execution_id)}
                        </Link>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-400">
                        <div>{formatTimestamp(dec.created_at)}</div>
                        {dec.decided_at && (
                          <div className="text-[11px] text-slate-500">
                            decided: {formatTimestamp(dec.decided_at)}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedDecisionId(dec.id);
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
        open={selectedDecisionId !== null}
        title="Recovery Decision Details"
        subtitle={selectedDecisionId ?? undefined}
        onClose={() => setSelectedDecisionId(null)}
      >
        {detailQuery.loading && !detailQuery.data ? (
          <LoadingState label="Loading decision detail…" />
        ) : detailQuery.error ? (
          <ErrorState error={detailQuery.error} onRetry={detailQuery.reload} />
        ) : (
          detailQuery.data && (
            <div className="space-y-5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <RecoveryActionBadge action={detailQuery.data.decision.recovery_action} />
                <StatusBadge value={detailQuery.data.decision.status} />
                {detailQuery.data.risk_level && (
                  <StatusBadge value={detailQuery.data.risk_level} />
                )}
              </div>

              <div className="rounded-xl border border-border bg-card p-4">
                <div className="text-slate-400">Reason</div>
                <p className="mt-1 text-sm text-slate-100">
                  {redactSensitiveText(detailQuery.data.decision.reason)}
                </p>
              </div>

              <dl className="grid grid-cols-2 gap-3 rounded-xl border border-border bg-card p-4">
                <div>
                  <dt className="text-slate-400">Diagnosis Category</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {detailQuery.data.diagnosis_category ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Diagnosis Certainty</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {detailQuery.data.diagnosis_certainty ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Financial Action</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {detailQuery.data.is_financial === null
                      ? "—"
                      : detailQuery.data.is_financial
                        ? "Yes"
                        : "No"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Requires Human Approval</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {detailQuery.data.requires_human_approval === null
                      ? "—"
                      : detailQuery.data.requires_human_approval
                        ? "Yes"
                        : "No"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Attempts (Current / Max)</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {detailQuery.data.current_attempt_count ?? "—"} /{" "}
                    {detailQuery.data.max_total_attempts ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Earliest Retry At</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {formatTimestamp(detailQuery.data.earliest_retry_at)}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Decided By</dt>
                  <dd className="mt-0.5 font-mono text-slate-200">
                    {detailQuery.data.decision.decided_by ?? "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">Decided At</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {formatTimestamp(detailQuery.data.decision.decided_at)}
                  </dd>
                </div>
              </dl>

              {detailQuery.data.eligibility_reason_codes.length > 0 && (
                <div className="rounded-xl border border-border bg-card p-4">
                  <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Eligibility Reason Codes
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {detailQuery.data.eligibility_reason_codes.map((code) => (
                      <span
                        key={code}
                        className="rounded border border-border bg-surface px-2 py-0.5 font-mono text-[11px] text-slate-200"
                      >
                        {code}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <Link
                to={`/executions/${detailQuery.data.decision.execution_id}`}
                className="inline-flex rounded-lg border border-indigo-500/40 bg-indigo-500/15 px-3 py-1.5 font-medium text-indigo-200 hover:bg-indigo-500/25"
              >
                Inspect Execution
              </Link>
            </div>
          )
        )}
      </DetailDrawer>
    </div>
  );
}
