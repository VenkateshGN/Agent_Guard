import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { DashboardRoutes } from "../App";
import { AuthProvider } from "../hooks/useAuth";

const OVERVIEW_PAYLOAD = {
  total_agents: 2,
  active_agents: 1,
  inactive_agents: 1,
  total_actions: 4,
  actions_awaiting_approval: 1,
  actions_approved: 1,
  actions_rejected: 0,
  actions_executing: 1,
  actions_escalated: 0,
  successful_executions: 1,
  failed_executions: 1,
  unknown_executions: 0,
  pending_recovery_decisions: 1,
};

function renderApp(initialRoute = "/") {
  return render(
    <AuthProvider>
      <MemoryRouter initialEntries={[initialRoute]}>
        <DashboardRoutes />
      </MemoryRouter>
    </AuthProvider>,
  );
}

describe("Authentication & protected routes", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  it("redirects unauthenticated users from protected routes to Login", () => {
    renderApp("/executions");
    expect(screen.getByRole("heading", { name: /AgentGuard Dashboard/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/Reviewer ID/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Reviewer Key/i)).toBeInTheDocument();
  });

  it("logs in with in-memory credentials, renders Overview, and logs out cleanly", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/ready") {
        return Promise.resolve(new Response(JSON.stringify({ status: "ready" }), { status: 200 }));
      }
      return Promise.resolve(new Response(JSON.stringify(OVERVIEW_PAYLOAD), { status: 200 }));
    });

    renderApp("/");
    await user.type(screen.getByLabelText(/Reviewer ID/i), "ops-reviewer");
    await user.type(screen.getByLabelText(/Reviewer Key/i), "secret-reviewer-key-value");
    await user.click(screen.getByRole("button", { name: /Sign in/i }));

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();
    });

    // Credentials MUST NOT be persisted in browser storage.
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);

    // Sign out clears session and returns to login.
    await user.click(screen.getByRole("button", { name: /Sign out/i }));
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: /AgentGuard Dashboard/i })).toBeInTheDocument();
    });
  });

  it("surfaces 401 and 503 login errors without leaking the entered key", async () => {
    const user = userEvent.setup();
    const enteredKey = "never-display-this-key-12345";

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: "INVALID_REVIEWER_CREDENTIALS",
            message: "Invalid or missing reviewer credentials.",
          },
        }),
        { status: 401 },
      ),
    );

    renderApp("/login");
    await user.type(screen.getByLabelText(/Reviewer ID/i), "ops-reviewer");
    await user.type(screen.getByLabelText(/Reviewer Key/i), enteredKey);
    await user.click(screen.getByRole("button", { name: /Sign in/i }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/401/);
    expect(alert).toHaveTextContent(/INVALID_REVIEWER_CREDENTIALS/);
    expect(alert).not.toHaveTextContent(enteredKey);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: "REVIEWER_AUTH_NOT_CONFIGURED",
            message: "Reviewer authentication is not configured.",
          },
        }),
        { status: 503 },
      ),
    );
    await user.click(screen.getByRole("button", { name: /Sign in/i }));

    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/REVIEWER_AUTH_NOT_CONFIGURED/);
    });
  });
});
