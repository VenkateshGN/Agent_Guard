import {
  Activity,
  CheckCircle2,
  FileText,
  GitCompare,
  LifeBuoy,
  ShieldCheck,
  UserCheck,
} from "lucide-react";

import { formatTimestamp } from "../../utils/format";
import { redactSensitiveText } from "../../utils/redact";
import {
  OUTCOME_STATE_SEMANTICS,
  type TimelineEntry,
  type TimelineStage,
} from "../../utils/timeline";
import { StatusBadge } from "./StatusBadge";

function StageIcon({ stage }: { stage: TimelineStage }) {
  switch (stage) {
    case "intake":
      return <FileText className="h-3.5 w-3.5 text-slate-300" aria-hidden="true" />;
    case "governance":
      return <ShieldCheck className="h-3.5 w-3.5 text-indigo-300" aria-hidden="true" />;
    case "approval":
      return <UserCheck className="h-3.5 w-3.5 text-amber-300" aria-hidden="true" />;
    case "reconciliation":
      return <GitCompare className="h-3.5 w-3.5 text-sky-300" aria-hidden="true" />;
    case "verification":
      return <CheckCircle2 className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />;
    case "recovery":
      return <LifeBuoy className="h-3.5 w-3.5 text-purple-300" aria-hidden="true" />;
    case "execution":
    default:
      return <Activity className="h-3.5 w-3.5 text-sky-300" aria-hidden="true" />;
  }
}

export function LifecycleTimeline({
  entries,
  emptyLabel = "No audit events recorded.",
}: {
  entries: TimelineEntry[];
  emptyLabel?: string;
}) {
  if (entries.length === 0) {
    return <p className="text-xs text-slate-500">{emptyLabel}</p>;
  }

  return (
    <ol className="relative space-y-2.5 border-l border-border pl-4" aria-label="Lifecycle timeline">
      {entries.map((entry) => (
        <li
          key={entry.id}
          className="relative rounded-lg border border-border bg-surface px-3 py-2.5 text-xs"
        >
          <span
            className="absolute -left-[21px] top-3 h-2 w-2 rounded-full border border-canvas bg-indigo-400"
            aria-hidden="true"
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <StageIcon stage={entry.stage} />
              <span className="font-mono font-medium text-slate-100">{entry.event_type}</span>
              <StatusBadge
                tone={entry.scope === "ACTION" ? "indigo" : "sky"}
                showDot={false}
              >
                {entry.scope}
              </StatusBadge>
            </div>
            <span className="font-mono text-[11px] text-slate-400">
              {formatTimestamp(entry.created_at)}
            </span>
          </div>
          <div className="mt-1 text-[11px] text-slate-400">
            {entry.actor_type}
            {entry.actor_id ? ` · ${redactSensitiveText(entry.actor_id)}` : ""}
          </div>
        </li>
      ))}
    </ol>
  );
}

export function OutcomeSemanticsLegend() {
  return (
    <section
      className="rounded-xl border border-border bg-card/70 p-4"
      aria-label="Outcome state semantics"
    >
      <h3 className="mb-2.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
        Execution &amp; Verification State Semantics
      </h3>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {OUTCOME_STATE_SEMANTICS.map((item) => (
          <div
            key={item.state}
            className="rounded-lg border border-border bg-surface p-2.5 text-[11px]"
          >
            <StatusBadge value={item.state} />
            <p className="mt-1.5 leading-snug text-slate-400">{item.meaning}</p>
          </div>
        ))}
      </div>
    </section>
  );
}
