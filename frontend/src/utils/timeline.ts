import type { DashboardAuditRef } from "../api/types";

export type TimelineScope = "ACTION" | "EXECUTION";

export type TimelineStage =
  | "intake"
  | "governance"
  | "approval"
  | "execution"
  | "reconciliation"
  | "verification"
  | "recovery"
  | "audit";

export interface TimelineEntry extends DashboardAuditRef {
  scope: TimelineScope;
  stage: TimelineStage;
}

export interface StateSemantic {
  state: string;
  meaning: string;
}

export const OUTCOME_STATE_SEMANTICS: StateSemantic[] = [
  { state: "SUCCEEDED", meaning: "Provider operation reported success (not yet verified)." },
  { state: "VERIFIED", meaning: "Independent outcome verification confirmed downstream state." },
  { state: "FAILED", meaning: "Operation is confirmed to have failed without ambiguity." },
  { state: "TIMEOUT", meaning: "Attempt hit its deadline; external side effect may have occurred." },
  {
    state: "UNKNOWN",
    meaning: "External outcome cannot currently be determined — never treat as FAILED.",
  },
  {
    state: "DISCREPANCY",
    meaning: "Verification conflicts with expected downstream state.",
  },
  {
    state: "INDETERMINATE",
    meaning: "Reconciliation or verification could not establish a conclusive outcome.",
  },
  {
    state: "ESCALATED",
    meaning: "Automatic safe resolution is exhausted; human intervention is required.",
  },
];

export function isReconciliationEvent(eventType: string): boolean {
  return (
    eventType.startsWith("execution.reconciliation_") ||
    eventType.startsWith("execution.reconciled_")
  );
}

export function classifyEventStage(eventType: string): TimelineStage {
  if (eventType.startsWith("action.received")) return "intake";
  if (eventType.startsWith("action.") || eventType.startsWith("policy.") || eventType.startsWith("risk.")) {
    return "governance";
  }
  if (eventType.startsWith("approval.")) return "approval";
  if (isReconciliationEvent(eventType)) return "reconciliation";
  if (eventType.startsWith("execution.verification") || eventType === "execution.verified") {
    return "verification";
  }
  if (eventType.startsWith("recovery.")) return "recovery";
  if (eventType.startsWith("execution.")) return "execution";
  return "audit";
}

function compareChronological(a: TimelineEntry, b: TimelineEntry): number {
  const ta = Date.parse(a.created_at);
  const tb = Date.parse(b.created_at);
  if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) {
    return ta - tb;
  }
  if (a.created_at !== b.created_at) {
    return a.created_at.localeCompare(b.created_at);
  }
  return a.id.localeCompare(b.id);
}

/**
 * Merge action-level (often execution_id = NULL) and execution-level audit events into one
 * deduplicated, chronologically ascending (oldest -> newest) lifecycle timeline.
 */
export function mergeLifecycleTimeline(
  actionEvents: DashboardAuditRef[],
  executionEvents: DashboardAuditRef[],
): TimelineEntry[] {
  const byId = new Map<string, TimelineEntry>();

  for (const ev of actionEvents) {
    byId.set(ev.id, {
      ...ev,
      scope: "ACTION",
      stage: classifyEventStage(ev.event_type),
    });
  }
  for (const ev of executionEvents) {
    byId.set(ev.id, {
      ...ev,
      scope: "EXECUTION",
      stage: classifyEventStage(ev.event_type),
    });
  }

  return Array.from(byId.values()).sort(compareChronological);
}
