import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { DashboardRoutes } from "../App";
import { statusTone } from "../components/common/StatusBadge";
import { AuthProvider } from "../hooks/useAuth";
import { redactSensitiveText } from "../utils/redact";
import { mergeLifecycleTimeline } from "../utils/timeline";

const ZERO_OVERVIEW = {
  total_agents: 1,
  active_agents: 1,
  inactive_agents: 0,
  total_actions: 1,
  actions_awaiting_approval: 0,
  actions_approved: 1,
  actions_rejected: 0,
  actions_executing: 0,
  actions_escalated: 0,
  successful_executions: 0,
  failed_executions: 0,
  unknown_executions: 1,
  pending_recovery_decisions: 1,
};

async function loginAndGo(route: string, mockFetch: typeof fetch) {
  const user = userEvent.setup();
  vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === "/ready") {
      return Promise.resolve(new Response(JSON.stringify({ status: "ready" }), { status: 200 }));
    }
    return mockFetch(input, init);
  });

  render(
    <AuthProvider>
      <MemoryRouter initialEntries={[route]}>
        <DashboardRoutes />
      </MemoryRouter>
    </AuthProvider>,
  );

  await user.type(screen.getByLabelText(/Reviewer ID/i), "ops-reviewer");
  await user.type(screen.getByLabelText(/Reviewer Key/i), "valid-reviewer-key");
  await user.click(screen.getByRole("button", { name: /Sign in/i }));
  return user;
}

describe("Step 8D — lifecycle timeline, outcome semantics, B1/B2 display & security", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("merges action-level (pre-execution) and execution-level events chronologically and deduplicates", () => {
    const actionEvents = [
      {
        id: "ev-2",
        event_type: "approval.requested",
        actor_type: "POLICY_ENGINE" as const,
        actor_id: "policy-engine",
        created_at: "2026-12-25T10:00:02Z",
      },
      {
        id: "ev-1",
        event_type: "action.received",
        actor_type: "AGENT" as const,
        actor_id: "demo-refund-agent",
        created_at: "2026-12-25T10:00:01Z",
      },
      {
        id: "ev-3",
        event_type: "execution.started",
        actor_type: "SYSTEM" as const,
        actor_id: "execution-controller",
        created_at: "2026-12-25T10:00:04Z",
      },
    ];
    const execEvents = [
      {
        id: "ev-4",
        event_type: "execution.reconciliation_attempted",
        actor_type: "SYSTEM" as const,
        actor_id: "reconciliation-service",
        created_at: "2026-12-25T10:00:08Z",
      },
      {
        id: "ev-3",
        event_type: "execution.started",
        actor_type: "SYSTEM" as const,
        actor_id: "execution-controller",
        created_at: "2026-12-25T10:00:04Z",
      },
    ];

    const merged = mergeLifecycleTimeline(actionEvents, execEvents);
    expect(merged.map((e) => e.id)).toEqual(["ev-1", "ev-2", "ev-3", "ev-4"]);
    expect(merged[0].scope).toBe("ACTION");
    expect(merged[1].scope).toBe("ACTION");
    expect(merged[2].scope).toBe("EXECUTION");
    expect(merged[3].stage).toBe("reconciliation");
  });

  it("assigns distinct badge tones for UNKNOWN, TIMEOUT, FAILED, SUCCEEDED, VERIFIED, DISCREPANCY, INDETERMINATE, ESCALATED", () => {
    expect(statusTone("SUCCEEDED")).toBe("emerald");
    expect(statusTone("VERIFIED")).toBe("emerald");
    expect(statusTone("UNKNOWN")).toBe("amber");
    expect(statusTone("INDETERMINATE")).toBe("amber");
    expect(statusTone("TIMEOUT")).toBe("orange");
    expect(statusTone("FAILED")).toBe("red");
    expect(statusTone("DISCREPANCY")).toBe("red");
    expect(statusTone("ESCALATED")).toBe("purple");
    // Ensure UNKNOWN is never visually grouped with FAILED or SUCCEEDED.
    expect(statusTone("UNKNOWN")).not.toBe(statusTone("FAILED"));
    expect(statusTone("UNKNOWN")).not.toBe(statusTone("SUCCEEDED"));
    expect(statusTone("TIMEOUT")).not.toBe(statusTone("FAILED"));
  });

  it("redacts sk_test_, rk_live_, ag_prod_, and ag_exec_ patterns in text", () => {
    const fakeStripeTest = "sk_" + "test_" + "51DemoExampleValue123456";
    const fakeRestricted = "rk_" + "live_" + "51DemoExampleValue123456";
    const fakeExecKey = "ag_exec_" + "abcd1234ef56";
    const clean = redactSensitiveText(
      `stripe=${fakeStripeTest} restricted=${fakeRestricted} key=${fakeExecKey}`,
    );
    expect(clean).not.toContain(fakeStripeTest);
    expect(clean).not.toContain(fakeRestricted);
    expect(clean).not.toContain(fakeExecKey);
    expect(clean).toContain("[REDACTED]");
  });

  it("renders Scenario B1 (known-reference reconciliation -> SUCCEEDED + VERIFIED) with chronological timeline", async () => {
    const actionId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    const execId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    await loginAndGo(`/executions/${execId}`, async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      if (url === `/api/v1/dashboard/executions/${execId}`) {
        return new Response(
          JSON.stringify({
            execution: {
              id: execId,
              action_id: actionId,
              agent_id: "11111111-1111-1111-1111-111111111111",
              status: "SUCCEEDED",
              attempt_count: 1,
              external_reference: "re_demo_000001",
              created_at: "2026-12-25T10:00:04Z",
              completed_at: "2026-12-25T10:00:10Z",
              verified_at: "2026-12-25T10:00:12Z",
            },
            verification_status: "VERIFIED",
            attempts: [
              {
                id: "att-1",
                attempt_number: 1,
                status: "TIMEOUT",
                error_type: "HardExecutionTimeout",
                external_reference: "re_demo_000001",
                started_at: "2026-12-25T10:00:04Z",
                completed_at: "2026-12-25T10:00:07Z",
              },
            ],
            diagnosis: null,
            recovery_decisions: [
              {
                id: "rec-1",
                execution_id: execId,
                recovery_action: "RECONCILE",
                status: "EXECUTED",
                reason: "Reconcile via known provider reference",
                decided_by: "ops-reviewer",
                created_at: "2026-12-25T10:00:08Z",
                decided_at: "2026-12-25T10:00:09Z",
                updated_at: "2026-12-25T10:00:10Z",
              },
            ],
            audit_events: [
              {
                id: "ev-5",
                event_type: "execution.verified",
                actor_type: "SYSTEM",
                actor_id: "verification-service",
                created_at: "2026-12-25T10:00:12Z",
              },
              {
                id: "ev-4",
                event_type: "execution.reconciled_succeeded",
                actor_type: "SYSTEM",
                actor_id: "reconciliation-service",
                created_at: "2026-12-25T10:00:10Z",
              },
              {
                id: "ev-3",
                event_type: "execution.started",
                actor_type: "SYSTEM",
                actor_id: "execution-controller",
                created_at: "2026-12-25T10:00:04Z",
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url === `/api/v1/dashboard/executions/${execId}/diagnosis`) {
        return new Response(
          JSON.stringify({
            execution_id: execId,
            action_id: actionId,
            category: "NETWORK_TIMEOUT",
            severity: "LOW",
            certainty: "INSUFFICIENT_EVIDENCE",
            may_have_executed: true,
            summary: "Timeout later reconciled as succeeded.",
            evidence: [{ source: "audit", code: "RECONCILED", detail: "Found re_demo_000001" }],
            suggested_next_step: "NO_ACTION",
            latest_attempt_number: 1,
            diagnosed_at: "2026-12-25T10:00:11Z",
          }),
          { status: 200 },
        );
      }
      if (url === `/api/v1/dashboard/actions/${actionId}`) {
        return new Response(
          JSON.stringify({
            action: {
              id: actionId,
              agent_id: "11111111-1111-1111-1111-111111111111",
              agent_name: "demo-refund-agent",
              action_type: "payment.refund",
              name: "Customer Refund",
              status: "COMPLETED",
              correlation_id: "corr_b1_001",
              created_at: "2026-12-25T10:00:01Z",
              updated_at: "2026-12-25T10:00:12Z",
            },
            description: "Refund ORD-B1",
            evaluation_status: "AWAITING_APPROVAL",
            policy: {
              final_effect: "REQUIRE_APPROVAL",
              reason_code: "APPROVAL_REQUIRED",
              winning_policy_version: 1,
              evaluated_policy_count: 1,
            },
            risk_assessment: {
              id: "risk-1",
              risk_score: 55,
              risk_level: "HIGH",
              evaluated_policy_version: 1,
              created_at: "2026-12-25T10:00:02Z",
            },
            approval: {
              id: "app-1",
              action_id: actionId,
              status: "APPROVED",
              created_at: "2026-12-25T10:00:02Z",
              expires_at: "2026-12-25T11:00:02Z",
              decided_at: "2026-12-25T10:00:03Z",
              approver_id: "ops-reviewer",
            },
            execution: null,
            audit_events: [
              {
                id: "ev-2",
                event_type: "approval.approved",
                actor_type: "HUMAN",
                actor_id: "ops-reviewer",
                created_at: "2026-12-25T10:00:03Z",
              },
              {
                id: "ev-1",
                event_type: "action.received",
                actor_type: "AGENT",
                actor_id: "demo-refund-agent",
                created_at: "2026-12-25T10:00:01Z",
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });

    await waitFor(() => {
      expect(screen.getAllByText("re_demo_000001").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getByText(/Action Governance Context/i)).toBeInTheDocument();
    expect(screen.getAllByText("demo-refund-agent").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("55/100")).toBeInTheDocument();
    expect(screen.getByText(/Reconciliation Attempts \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Execution Attempts \(1\)/i)).toBeInTheDocument();

    const timelineList = screen.getByRole("list", { name: /Lifecycle timeline/i });
    const items = within(timelineList).getAllByRole("listitem");
    expect(items).toHaveLength(5);
    expect(items[0]).toHaveTextContent("action.received");
    expect(items[0]).toHaveTextContent("ACTION");
    expect(items[1]).toHaveTextContent("approval.approved");
    expect(items[2]).toHaveTextContent("execution.started");
    expect(items[3]).toHaveTextContent("execution.reconciled_succeeded");
    expect(items[4]).toHaveTextContent("execution.verified");

    // Read-only view: no fake approve/reject/execute buttons.
    expect(screen.queryByRole("button", { name: /Approve/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Execute/i })).not.toBeInTheDocument();
  });

  it("renders Scenario B2 (unknown-reference ESCALATED), missing optional fields, and empty history", async () => {
    const actionId = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    const execId = "dddddddd-dddd-dddd-dddd-dddddddddddd";

    await loginAndGo(`/executions/${execId}`, async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      if (url === `/api/v1/dashboard/executions/${execId}`) {
        return new Response(
          JSON.stringify({
            execution: {
              id: execId,
              action_id: actionId,
              agent_id: "11111111-1111-1111-1111-111111111111",
              status: "ESCALATED",
              attempt_count: 1,
              external_reference: null,
              created_at: "2026-12-25T10:00:04Z",
              completed_at: null,
              verified_at: null,
            },
            verification_status: "UNVERIFIED",
            attempts: [],
            diagnosis: null,
            recovery_decisions: [],
            audit_events: [],
          }),
          { status: 200 },
        );
      }
      if (url === `/api/v1/dashboard/executions/${execId}/diagnosis`) {
        return new Response(
          JSON.stringify({
            execution_id: execId,
            action_id: actionId,
            category: "NETWORK_TIMEOUT",
            severity: "HIGH",
            certainty: "POTENTIALLY_EXECUTED",
            may_have_executed: true,
            summary: "Timeout; no refund ID returned. api_key=LEAKED_TEST_VALUE",
            evidence: [],
            suggested_next_step: "RECONCILE",
            latest_attempt_number: 1,
            diagnosed_at: "2026-12-25T10:00:08Z",
          }),
          { status: 200 },
        );
      }
      if (url === `/api/v1/dashboard/actions/${actionId}`) {
        return new Response(
          JSON.stringify({
            action: {
              id: actionId,
              agent_id: "11111111-1111-1111-1111-111111111111",
              agent_name: "demo-refund-agent",
              action_type: "payment.refund",
              name: "Customer Refund",
              status: "ESCALATED",
              correlation_id: "corr_b2_001",
              created_at: "2026-12-25T10:00:01Z",
              updated_at: "2026-12-25T10:00:09Z",
            },
            description: null,
            evaluation_status: "ESCALATED",
            policy: null,
            risk_assessment: null,
            approval: null,
            execution: null,
            audit_events: [],
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });

    await waitFor(() => {
      expect(screen.getByText(/ESCALATED — Human intervention required/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/No provider reference was confirmed/i)).toBeInTheDocument();
    expect(screen.getByText("Not confirmed")).toBeInTheDocument();
    expect(screen.getByText(/No audit events recorded/i)).toBeInTheDocument();
    expect(screen.getByText(/No execution attempts recorded/i)).toBeInTheDocument();
    expect(screen.getByText(/No reconciliation attempts recorded/i)).toBeInTheDocument();
    expect(screen.queryByText(/LEAKED_TEST_VALUE/)).not.toBeInTheDocument();
  });

  it("renders explicit UNKNOWN uncertainty banner (never FAILED)", async () => {
    const execId = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";
    const actionId = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    await loginAndGo(`/executions/${execId}`, async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      if (url === `/api/v1/dashboard/executions/${execId}`) {
        return new Response(
          JSON.stringify({
            execution: {
              id: execId,
              action_id: actionId,
              agent_id: "11111111-1111-1111-1111-111111111111",
              status: "UNKNOWN",
              attempt_count: 1,
              external_reference: null,
              created_at: "2026-12-25T10:00:04Z",
              completed_at: null,
              verified_at: null,
            },
            verification_status: "UNVERIFIED",
            attempts: [],
            diagnosis: null,
            recovery_decisions: [],
            audit_events: [],
          }),
          { status: 200 },
        );
      }
      return new Response("{}", { status: 404 });
    });

    await waitFor(() => {
      expect(screen.getByText(/Outcome UNKNOWN — NOT confirmed FAILED/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Do not blindly retry this operation/i)).toBeInTheDocument();
  });

  it("shows API error state on ExecutionDetails failure", async () => {
    const execId = "99999999-9999-9999-9999-999999999999";
    await loginAndGo(`/executions/${execId}`, async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(
        JSON.stringify({ error: { code: "NOT_FOUND", message: "Execution not found" } }),
        { status: 404 },
      );
    });

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/Execution not found/);
    });
  });

  it("shows ACTION vs EXECUTION scope badges and chronological sort toggle on AuditLogs", async () => {
    const user = await loginAndGo("/audit-logs", async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "ev-b",
              event_type: "execution.timeout",
              actor_type: "SYSTEM",
              actor_id: "execution-controller",
              action_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              execution_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
              created_at: "2026-12-25T10:00:05Z",
              event_data: {},
            },
            {
              id: "ev-a",
              event_type: "action.received",
              actor_type: "AGENT",
              actor_id: "demo-refund-agent",
              action_id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              execution_id: null,
              created_at: "2026-12-25T10:00:01Z",
              event_data: {},
            },
          ],
          total: 2,
          limit: 20,
          offset: 0,
        }),
        { status: 200 },
      );
    });

    await waitFor(() => {
      expect(screen.getByText("action.received")).toBeInTheDocument();
    });
    expect(screen.getByText("ACTION")).toBeInTheDocument();
    expect(screen.getByText("EXECUTION")).toBeInTheDocument();

    const rowsBefore = screen.getAllByRole("row").slice(1);
    expect(rowsBefore[0]).toHaveTextContent("execution.timeout");

    await user.click(screen.getByRole("button", { name: /Sort:/i }));
    const rowsAfter = screen.getAllByRole("row").slice(1);
    expect(rowsAfter[0]).toHaveTextContent("action.received");
  });
});
