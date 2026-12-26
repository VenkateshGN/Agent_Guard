import {
  Activity,
  AlertOctagon,
  Bot,
  CheckCircle2,
  Clock,
  HelpCircle,
  Info,
  LifeBuoy,
  ShieldCheck,
  XCircle,
  Zap,
} from "lucide-react";

import { dashboardApi } from "../api/dashboard";
import {
  StatusBarChartCard,
  StatusDonutChartCard,
  type DistributionDatum,
} from "../components/charts/DistributionCharts";
import { ErrorState, LoadingState } from "../components/common/StateViews";
import { KpiCard } from "../components/dashboard/KpiCard";
import { useDashboardQuery } from "../hooks/useDashboardQuery";

export function Overview() {
  const { data, loading, error, reload } = useDashboardQuery(
    (creds, signal) => dashboardApi.getOverview(creds, signal),
    [],
  );

  if (loading && !data) {
    return <LoadingState label="Loading dashboard overview…" />;
  }

  // Never render zeros on API failure.
  if (error) {
    return <ErrorState error={error} onRetry={reload} title="Failed to load dashboard overview" />;
  }

  if (!data) {
    return <LoadingState label="Waiting for overview metrics…" />;
  }

  const actionDistribution: DistributionDatum[] = [
    { name: "Awaiting Approval", value: data.actions_awaiting_approval, color: "#f59e0b" },
    { name: "Approved", value: data.actions_approved, color: "#10b981" },
    { name: "Rejected", value: data.actions_rejected, color: "#ef4444" },
    { name: "Executing", value: data.actions_executing, color: "#38bdf8" },
    { name: "Escalated", value: data.actions_escalated, color: "#a855f7" },
  ];

  const executionDistribution: DistributionDatum[] = [
    { name: "Succeeded", value: data.successful_executions, color: "#10b981" },
    { name: "Failed", value: data.failed_executions, color: "#ef4444" },
    { name: "Unknown", value: data.unknown_executions, color: "#f59e0b" },
  ];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
        <KpiCard
          label="Total Agents"
          value={data.total_agents}
          hint={`${data.inactive_agents} inactive`}
          icon={Bot}
          accent="indigo"
        />
        <KpiCard
          label="Active Agents"
          value={data.active_agents}
          hint="Status = ACTIVE"
          icon={ShieldCheck}
          accent="emerald"
        />
        <KpiCard
          label="Total Actions"
          value={data.total_actions}
          hint={`${data.actions_approved} approved · ${data.actions_rejected} rejected`}
          icon={Zap}
          accent="sky"
        />
        <KpiCard
          label="Pending Approvals"
          value={data.actions_awaiting_approval}
          hint="Awaiting human review"
          icon={Clock}
          accent="amber"
        />
        <KpiCard
          label="Executing Actions"
          value={data.actions_executing}
          hint="Currently in flight"
          icon={Activity}
          accent="sky"
        />
        <KpiCard
          label="Successful Executions"
          value={data.successful_executions}
          hint="Logical executions"
          icon={CheckCircle2}
          accent="emerald"
        />
        <KpiCard
          label="Failed Executions"
          value={data.failed_executions}
          hint="Confirmed failure"
          icon={XCircle}
          accent="red"
        />
        <KpiCard
          label="Unknown Executions"
          value={data.unknown_executions}
          hint="Ambiguous — NOT failed"
          icon={HelpCircle}
          accent="amber"
        />
        <KpiCard
          label="Pending Recovery"
          value={data.pending_recovery_decisions}
          hint="Awaiting decision"
          icon={LifeBuoy}
          accent="purple"
        />
        <KpiCard
          label="Escalated Actions"
          value={data.actions_escalated}
          hint="Requires intervention"
          icon={AlertOctagon}
          accent="purple"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <StatusBarChartCard
          title="Action Status Distribution"
          subtitle="Current aggregate counts from GET /api/v1/dashboard/overview"
          data={actionDistribution}
        />
        <StatusDonutChartCard
          title="Execution Status Distribution"
          subtitle="Logical executions (individual attempts are never double-counted)"
          data={executionDistribution}
        />
      </div>

      <div className="flex items-start gap-3 rounded-xl border border-border bg-card/70 p-4 text-xs text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
        <div>
          <span className="font-semibold text-slate-100">Time-series charts unavailable:</span>{" "}
          The current <code>GET /api/v1/dashboard/overview</code> endpoint returns point-in-time
          PostgreSQL aggregates only. Historical trend data is intentionally omitted rather than
          synthesized.
        </div>
      </div>
    </div>
  );
}
