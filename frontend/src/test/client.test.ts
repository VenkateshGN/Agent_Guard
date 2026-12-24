import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, apiGet, buildQueryString } from "../api/client";
import { dashboardApi } from "../api/dashboard";
import {
  REDACTED_VALUE,
  formatSafeJson,
  redactSensitive,
  redactSensitiveText,
} from "../utils/redact";

describe("API client & secret redaction", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("sends X-Reviewer-Key and X-Reviewer-ID headers on authenticated GET requests", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          total_agents: 2,
          active_agents: 1,
          inactive_agents: 1,
          total_actions: 5,
          actions_awaiting_approval: 1,
          actions_approved: 1,
          actions_rejected: 0,
          actions_executing: 1,
          actions_escalated: 0,
          successful_executions: 1,
          failed_executions: 1,
          unknown_executions: 0,
          pending_recovery_decisions: 1,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const data = await dashboardApi.getOverview({
      reviewerKey: "test-reviewer-secret-key",
      reviewerId: "ops-reviewer",
    });

    expect(data.total_agents).toBe(2);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/dashboard/overview");
    expect(init?.method).toBe("GET");
    expect(init?.headers).toMatchObject({
      "X-Reviewer-Key": "test-reviewer-secret-key",
      "X-Reviewer-ID": "ops-reviewer",
      Accept: "application/json",
    });
  });

  it("builds clean query strings omitting empty values", () => {
    expect(
      buildQueryString({
        limit: 20,
        offset: 0,
        search: "alpha",
        status: "",
        environment: undefined,
      }),
    ).toBe("?limit=20&offset=0&search=alpha");
  });

  it("classifies 401, 503 unconfigured, network, and invalid JSON errors cleanly", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: "INVALID_REVIEWER_CREDENTIALS",
            message: "Invalid or missing reviewer credentials.",
            correlation_id: "corr_401",
          },
        }),
        { status: 401 },
      ),
    );
    await expect(apiGet("/api/v1/dashboard/overview")).rejects.toMatchObject({
      kind: "auth",
      status: 401,
      code: "INVALID_REVIEWER_CREDENTIALS",
      correlationId: "corr_401",
    });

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
    await expect(apiGet("/api/v1/dashboard/overview")).rejects.toMatchObject({
      kind: "config",
      status: 503,
      code: "REVIEWER_AUTH_NOT_CONFIGURED",
    });

    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(apiGet("/api/v1/dashboard/overview")).rejects.toBeInstanceOf(ApiError);

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response("<html>bad gateway</html>", { status: 200 }),
    );
    await expect(apiGet("/api/v1/dashboard/overview")).rejects.toMatchObject({
      kind: "invalid_response",
      code: "INVALID_RESPONSE",
    });
  });

  it("rejects mismatched response shapes via validator", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ unexpected: true }), { status: 200 }),
    );
    await expect(
      dashboardApi.getOverview({ reviewerKey: "k", reviewerId: "ops" }),
    ).rejects.toMatchObject({
      kind: "invalid_response",
      code: "INVALID_RESPONSE",
    });
  });

  it("redacts sensitive keys recursively for defense-in-depth rendering", () => {
    const input = {
      outcome: "DISCREPANCY",
      api_key: "ag_secret_123",
      claim_token: "tok_999",
      nested: {
        idempotency_key: "idem_secret",
        authorization: "Bearer xyz",
        safe_field: "visible",
      },
      items: [{ key_hash: "deadbeef", risk_score: 40 }],
    };

    const redacted = redactSensitive(input) as Record<string, unknown>;
    expect(redacted.outcome).toBe("DISCREPANCY");
    expect(redacted.api_key).toBe(REDACTED_VALUE);
    expect(redacted.claim_token).toBe(REDACTED_VALUE);

    const formatted = formatSafeJson(input);
    expect(formatted).not.toContain("ag_secret_123");
    expect(formatted).not.toContain("tok_999");
    expect(formatted).not.toContain("idem_secret");
    expect(formatted).not.toContain("deadbeef");
    expect(formatted).toContain("visible");
  });

  it("redacts inline secrets in recovery reason text while preserving explanations", () => {
    const fakeKey = "ag_" + "dev_" + "123456789." + "Q".repeat(20);
    const fakeExecIdem = "ag_" + "exec_" + "deadbeef".repeat(4);
    const raw = `Retry blocked for ${fakeKey}, Bearer SyntheticJwtToken1234, claim_token=tok_xyz, idempotency_key=${fakeExecIdem}. Escalated to ops.`;
    const safe = redactSensitiveText(raw);

    expect(safe).toContain("Retry blocked for");
    expect(safe).toContain("Escalated to ops.");
    expect(safe).toContain(REDACTED_VALUE);
    expect(safe).not.toContain(fakeKey);
    expect(safe).not.toContain("SyntheticJwtToken1234");
    expect(safe).not.toContain("tok_xyz");
    expect(safe).not.toContain(fakeExecIdem);
  });
});
