import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { DashboardRoutes } from "../App";
import { AuthProvider } from "../hooks/useAuth";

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

const ZERO_OVERVIEW = {
  total_agents: 0,
  active_agents: 0,
  inactive_agents: 0,
  total_actions: 0,
  actions_awaiting_approval: 0,
  actions_approved: 0,
  actions_rejected: 0,
  actions_executing: 0,
  actions_escalated: 0,
  successful_executions: 0,
  failed_executions: 0,
  unknown_executions: 0,
  pending_recovery_decisions: 0,
};

describe("Dashboard pages — states, filters, pagination, and safety", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders error state (never zeros) when Overview request fails after sign-in", async () => {
    let calls = 0;
    await loginAndGo("/", async () => {
      calls += 1;
      if (calls === 1) {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(
        JSON.stringify({ error: { code: "SERVER_ERROR", message: "DB unavailable" } }),
        { status: 500 },
      );
    });

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/DB unavailable/);
    });
    expect(screen.queryByText("Total Agents")).not.toBeInTheDocument();
  });

  it("renders zero-data notice explicitly when Overview counts are all 0", async () => {
    await loginAndGo("/", async () => new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 }));

    await waitFor(() => {
      expect(screen.getByText("Total Agents")).toBeInTheDocument();
    });
    expect(screen.getAllByText(/No recorded data yet/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Time-series charts unavailable/i)).toBeInTheDocument();
  });

  it("supports Agents search, filters, and backend pagination", async () => {
    const requestedUrls: string[] = [];
    const user = await loginAndGo("/agents", async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      requestedUrls.push(url);
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "11111111-1111-1111-1111-111111111111",
              name: "billing-agent",
              environment: "production",
              status: "ACTIVE",
              created_at: "2026-12-01T10:00:00Z",
              updated_at: "2026-12-01T10:00:00Z",
            },
          ],
          total: 25,
          limit: 20,
          offset: url.includes("offset=20") ? 20 : 0,
        }),
        { status: 200 },
      );
    });

    await waitFor(() => {
      expect(screen.getByText("billing-agent")).toBeInTheDocument();
    });

    // Trigger pagination Next.
    await user.click(screen.getByRole("button", { name: /Next page/i }));
    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes("offset=20"))).toBe(true);
    });

    // Trigger search filter.
    await user.type(screen.getByLabelText(/Search agent name/i), "billing");
    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes("search=billing"))).toBe(true);
    });
  });

  it("renders empty state when filtered list returns zero items", async () => {
    await loginAndGo("/approvals", async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], total: 0, limit: 20, offset: 0 }), {
        status: 200,
      });
    });

    await waitFor(() => {
      expect(screen.getByText("No approvals found")).toBeInTheDocument();
    });
    expect(screen.getByText(/Read-only monitoring view/i)).toBeInTheDocument();
  });

  it("distinguishes all 6 recovery actions in Recovery Center (read-only)", async () => {
    await loginAndGo("/recovery", async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
              execution_id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
              recovery_action: "RECONCILE",
              status: "PENDING",
              reason: "Provider timeout; api_key=SHOULD_NOT_LEAK requires reconciliation",
              decided_by: null,
              created_at: "2026-12-01T10:00:00Z",
              decided_at: null,
              updated_at: "2026-12-01T10:00:00Z",
            },
          ],
          total: 1,
          limit: 20,
          offset: 0,
        }),
        { status: 200 },
      );
    });

    await waitFor(() => {
      expect(screen.getByText(/requires reconciliation/i)).toBeInTheDocument();
    });
    expect(screen.queryByText(/SHOULD_NOT_LEAK/)).not.toBeInTheDocument();
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();
    for (const action of ["RETRY", "RECONCILE", "COMPENSATE", "WAIT", "ESCALATE", "NO_ACTION"]) {
      expect(screen.getAllByText(action).length).toBeGreaterThanOrEqual(1);
    }
    expect(screen.queryByRole("button", { name: /Approve/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Execute/i })).not.toBeInTheDocument();
  });

  it("redacts sensitive metadata when expanding an audit event row", async () => {
    const user = await loginAndGo("/audit-logs", async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/v1/dashboard/overview") {
        return new Response(JSON.stringify(ZERO_OVERVIEW), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "cccccccc-cccc-cccc-cccc-cccccccccccc",
              event_type: "execution.verification_attempted",
              actor_type: "SYSTEM",
              actor_id: "verifier",
              action_id: "dddddddd-dddd-dddd-dddd-dddddddddddd",
              execution_id: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
              created_at: "2026-12-01T10:00:00Z",
              event_data: {
                outcome: "INDETERMINATE",
                claim_token: "SHOULD_NEVER_RENDER",
              },
            },
          ],
          total: 1,
          limit: 20,
          offset: 0,
        }),
        { status: 200 },
      );
    });

    await waitFor(() => {
      expect(screen.getByText("execution.verification_attempted")).toBeInTheDocument();
    });
    await user.click(screen.getByText("execution.verification_attempted"));
    expect(await screen.findByText(/Sanitized Metadata/i)).toBeInTheDocument();
    expect(screen.getByText(/INDETERMINATE/)).toBeInTheDocument();
    expect(screen.getByText(/\[REDACTED\]/)).toBeInTheDocument();
    expect(screen.queryByText(/SHOULD_NEVER_RENDER/)).not.toBeInTheDocument();
  });
});
