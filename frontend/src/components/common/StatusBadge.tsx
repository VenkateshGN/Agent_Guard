import type { ReactNode } from "react";

export type BadgeTone =
  | "emerald"
  | "amber"
  | "orange"
  | "red"
  | "sky"
  | "indigo"
  | "purple"
  | "slate";

const TONE_CLASSES: Record<BadgeTone, string> = {
  emerald: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  amber: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  orange: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  red: "bg-red-500/15 text-red-300 border-red-500/30",
  sky: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  indigo: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  purple: "bg-purple-500/15 text-purple-300 border-purple-500/30",
  slate: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};

const DOT_CLASSES: Record<BadgeTone, string> = {
  emerald: "bg-emerald-400",
  amber: "bg-amber-400",
  orange: "bg-orange-400",
  red: "bg-red-400",
  sky: "bg-sky-400",
  indigo: "bg-indigo-400",
  purple: "bg-purple-400",
  slate: "bg-slate-400",
};

// eslint-disable-next-line react-refresh/only-export-components
export function statusTone(status: string | null | undefined): BadgeTone {
  switch ((status ?? "").toUpperCase()) {
    case "ACTIVE":
    case "APPROVED":
    case "ALLOW":
    case "COMPLETED":
    case "SUCCEEDED":
    case "VERIFIED":
    case "EXECUTED":
    case "LOW":
    case "CONFIRMED_NO_SIDE_EFFECT":
    case "PRODUCTION":
      return "emerald";
    case "AWAITING_APPROVAL":
    case "PENDING":
    case "REQUIRE_APPROVAL":
    case "UNKNOWN":
    case "INDETERMINATE":
    case "RECOVERY_PENDING":
    case "UNVERIFIED":
    case "WAIT":
    case "MEDIUM":
    case "POTENTIALLY_EXECUTED":
    case "STAGING":
      return "amber";
    case "TIMEOUT":
      return "orange";
    case "REJECTED":
    case "DENY":
    case "DENIED":
    case "FAILED":
    case "REVOKED":
    case "DISCREPANCY":
    case "CRITICAL":
    case "HIGH":
    case "CONFIRMED_EXECUTED_INCONSISTENT":
      return "red";
    case "EXECUTING":
    case "RECONCILING":
    case "VALIDATING":
    case "STARTED":
    case "RECONCILE":
    case "RETRY":
    case "DEVELOPMENT":
      return "sky";
    case "ESCALATED":
    case "ESCALATE":
    case "COMPENSATE":
      return "purple";
    case "SUSPENDED":
    case "EXPIRED":
    case "CANCELLED":
    case "NO_ACTION":
    case "RECEIVED":
    case "CREATED":
    case "NOT_APPLICABLE":
    case "INSUFFICIENT_EVIDENCE":
    default:
      return "slate";
  }
}

export function StatusBadge({
  value,
  tone,
  children,
  showDot = true,
}: {
  value?: string | null;
  tone?: BadgeTone;
  children?: ReactNode;
  showDot?: boolean;
}) {
  const resolvedTone = tone ?? statusTone(value);
  const label = children ?? (value ? value.replace(/_/g, " ") : "—");
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium tracking-wide ${TONE_CLASSES[resolvedTone]}`}
    >
      {showDot && (
        <span className={`h-1.5 w-1.5 rounded-full ${DOT_CLASSES[resolvedTone]}`} aria-hidden="true" />
      )}
      {label}
    </span>
  );
}
