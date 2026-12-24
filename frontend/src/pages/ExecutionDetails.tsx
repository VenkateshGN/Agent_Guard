import { AlertTriangle, ArrowLeft, ShieldAlert } from "lucide-react";
import { Link, useParams } from "react-router-dom";

import { dashboardApi } from "../api/dashboard";
import { ErrorState, LoadingState } from "../components/common/StateViews";
import { StatusBadge } from "../components/common/StatusBadge";
import { useDashboardQuery } from "../hooks/useDashboardQuery";
import { formatTimestamp } from "../utils/format";
import { redactSensitiveText } from "../utils/redact";

export function ExecutionDetails() {
  const { executionId = "" } = useParams<{ executionId: string }>();

  const detailQuery = useDashboardQuery(
    (creds, signal) => dashboardApi.getExecutionDetail(creds, executionId, signal),
    [executionId],
  );

  // Also query the dedicated diagnosis endpoint so reviewers always see the latest classification.
  const diagQuery = useDashboardQuery(
    (creds, signal) => dashboardApi.getExecutionDiagnosis(creds, executionId, signal),
    [executionId],
  );

  if (detailQuery.loading && !detailQuery.data) {
    return <LoadingState label="Loading execution details…" />;
  }

  if (detailQuery.error) {
    return (
      <div className="space-y-4">
        <Link
          to="/executions"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-300 hover:text-indigo-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to executions
        </Link>
        <ErrorState error={detailQuery.error} onRetry={detailQuery.reload} />
      </div>
    );
  }

  if (!detailQuery.data) return null;

  const { execution, verification_status, attempts, recovery_decisions, audit_events } =
    detailQuery.data;
  const diagnosis = diagQuery.data ?? detailQuery.data.diagnosis;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link
          to="/executions"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-300 hover:text-indigo-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to executions
        </Link>
        <span className="font-mono text-xs text-slate-400">execution_id: {execution.id}</span>
      </div>

      {/* Summary card */}
      <div className="grid grid-cols-1 gap-4 rounded-xl border border-border bg-card p-5 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Execution Status</div>
          <div className="mt-1.5">
            <StatusBadge value={execution.status} />
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Verification Status
          </div>
          <div className="mt-1.5">
            <StatusBadge value={verification_status} />
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Attempt Count</div>
          <div className="mt-1 font-mono text-xl font-semibold text-slate-100">
            {execution.attempt_count}
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            External Reference
          </div>
          <div className="mt-1.5 break-all font-mono text-xs text-slate-200">
            {execution.external_reference ?? "—"}
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Action ID</div>
          <div className="mt-1 break-all font-mono text-xs text-slate-300">{execution.action_id}</div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Created</div>
          <div className="mt-1 text-xs text-slate-300">{formatTimestamp(execution.created_at)}</div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Completed</div>
          <div className="mt-1 text-xs text-slate-300">
            {formatTimestamp(execution.completed_at)}
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Verified</div>
          <div className="mt-1 text-xs text-slate-300">
            {formatTimestamp(execution.verified_at)}
          </div>
        </div>
      </div>

      {/* Diagnosis panel */}
      <section className="rounded-xl border border-border bg-card p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <ShieldAlert className="h-4 w-4 text-indigo-400" aria-hidden="true" />
            Failure Diagnosis
          </h2>
          {diagnosis && (
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge value={diagnosis.severity} />
              <StatusBadge value={diagnosis.certainty} />
            </div>
          )}
        </div>
        {diagQuery.error && !diagnosis ? (
          <ErrorState error={diagQuery.error} onRetry={diagQuery.reload} title="Diagnosis error" />
        ) : diagnosis ? (
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-lg border border-border bg-surface p-3">
                <div className="text-slate-400">Category</div>
                <div className="mt-1 font-mono font-medium text-slate-100">
                  {diagnosis.category}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-surface p-3">
                <div className="text-slate-400">May Have Executed</div>
                <div className="mt-1 flex items-center gap-1.5 font-medium">
                  {diagnosis.may_have_executed ? (
                    <>
                      <AlertTriangle className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                      <span className="text-amber-300">Yes — side effect possible</span>
                    </>
                  ) : (
                    <span className="text-emerald-300">No side effect confirmed</span>
                  )}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-surface p-3">
                <div className="text-slate-400">Suggested Next Step</div>
                <div className="mt-1">
                  <StatusBadge value={diagnosis.suggested_next_step} />
                </div>
              </div>
            </div>

            <p className="rounded-lg border border-border bg-surface p-3 text-slate-200">
              {diagnosis.summary}
            </p>

            {diagnosis.evidence.length > 0 && (
              <div>
                <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Structured Evidence ({diagnosis.evidence.length})
                </h3>
                <ul className="divide-y divide-border rounded-lg border border-border bg-surface">
                  {diagnosis.evidence.map((ev, idx) => (
                    <li key={`${ev.source}-${ev.code}-${idx}`} className="px-3 py-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="rounded bg-card px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
                          {ev.source}
                        </span>
                        <span className="font-mono text-slate-200">{ev.code}</span>
                      </div>
                      <p className="mt-0.5 text-slate-400">{ev.detail}</p>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <p className="text-xs text-slate-500">No diagnosis available for this execution.</p>
        )}
      </section>

      {/* Attempts history */}
      <section className="overflow-hidden rounded-xl border border-border bg-card">
        <div className="border-b border-border px-5 py-3">
          <h2 className="text-sm font-semibold text-slate-100">
            Attempt History ({attempts.length})
          </h2>
        </div>
        {attempts.length === 0 ? (
          <p className="p-5 text-xs text-slate-500">No execution attempts recorded.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-surface uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">#</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Error Type</th>
                  <th className="px-4 py-2.5">External Ref</th>
                  <th className="px-4 py-2.5">Started</th>
                  <th className="px-4 py-2.5">Completed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {attempts.map((att) => (
                  <tr key={att.id}>
                    <td className="px-4 py-2.5 font-mono text-slate-200">{att.attempt_number}</td>
                    <td className="px-4 py-2.5">
                      <StatusBadge value={att.status} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {att.error_type ?? "—"}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">
                      {att.external_reference ?? "—"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      {formatTimestamp(att.started_at)}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">
                      {formatTimestamp(att.completed_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Recovery summary + Audit refs */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="rounded-xl border border-border bg-card p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-100">
            Recovery Decisions ({recovery_decisions.length})
          </h2>
          {recovery_decisions.length === 0 ? (
            <p className="text-xs text-slate-500">No recovery decisions recorded.</p>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {recovery_decisions.map((dec) => (
                <li key={dec.id} className="rounded-lg border border-border bg-surface p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <StatusBadge value={dec.recovery_action} />
                      <StatusBadge value={dec.status} />
                    </div>
                    <span className="text-[11px] text-slate-500">
                      {formatTimestamp(dec.created_at)}
                    </span>
                  </div>
                  <p className="mt-2 text-slate-300">{redactSensitiveText(dec.reason)}</p>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-xl border border-border bg-card p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-100">
            Recent Audit Events ({audit_events.length})
          </h2>
          {audit_events.length === 0 ? (
            <p className="text-xs text-slate-500">No audit events recorded.</p>
          ) : (
            <ul className="divide-y divide-border rounded-lg border border-border bg-surface text-xs">
              {audit_events.map((ev) => (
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
        </section>
      </div>
    </div>
  );
}
