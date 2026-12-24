import type { LucideIcon } from "lucide-react";

export type KpiAccent = "indigo" | "emerald" | "amber" | "red" | "sky" | "purple" | "slate";

const ACCENT_STYLES: Record<KpiAccent, string> = {
  indigo: "text-indigo-300 bg-indigo-500/10 border-indigo-500/20",
  emerald: "text-emerald-300 bg-emerald-500/10 border-emerald-500/20",
  amber: "text-amber-300 bg-amber-500/10 border-amber-500/20",
  red: "text-red-300 bg-red-500/10 border-red-500/20",
  sky: "text-sky-300 bg-sky-500/10 border-sky-500/20",
  purple: "text-purple-300 bg-purple-500/10 border-purple-500/20",
  slate: "text-slate-300 bg-slate-500/10 border-slate-500/20",
};

export function KpiCard({
  label,
  value,
  hint,
  icon: Icon,
  accent = "indigo",
}: {
  label: string;
  value: number | string;
  hint?: string;
  icon: LucideIcon;
  accent?: KpiAccent;
}) {
  return (
    <div className="flex flex-col justify-between rounded-xl border border-border bg-card p-4 transition hover:border-slate-700">
      <div className="flex items-start justify-between gap-2">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</span>
        <span className={`rounded-lg border p-1.5 ${ACCENT_STYLES[accent]}`}>
          <Icon className="h-4 w-4" aria-hidden="true" />
        </span>
      </div>
      <div className="mt-3">
        <div className="font-mono text-2xl font-semibold tabular-nums text-slate-100">{value}</div>
        {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
      </div>
    </div>
  );
}
