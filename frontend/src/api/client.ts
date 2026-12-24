import type { ReviewerCredentials } from "./types";

export type ApiErrorKind =
  | "auth"
  | "config"
  | "validation"
  | "not_found"
  | "network"
  | "server"
  | "invalid_response";

export class ApiError extends Error {
  readonly status: number | null;
  readonly code: string;
  readonly kind: ApiErrorKind;
  readonly correlationId: string | null;

  constructor(params: {
    message: string;
    status: number | null;
    code: string;
    kind: ApiErrorKind;
    correlationId?: string | null;
  }) {
    super(params.message);
    this.name = "ApiError";
    this.status = params.status;
    this.code = params.code;
    this.kind = params.kind;
    this.correlationId = params.correlationId ?? null;
  }
}

export function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL?.trim() ?? "";
  return configured.replace(/\/+$/, "");
}

export function buildQueryString(
  params: Record<string, string | number | undefined | null>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

function classifyStatus(status: number, code: string): ApiErrorKind {
  if (status === 401 || status === 403) return "auth";
  if (status === 503 && code === "REVIEWER_AUTH_NOT_CONFIGURED") return "config";
  if (status === 404) return "not_found";
  if (status === 400 || status === 422) return "validation";
  if (status >= 500) return "server";
  return "server";
}

interface CanonicalErrorEnvelope {
  error?: {
    code?: unknown;
    message?: unknown;
    correlation_id?: unknown;
  };
}

function extractCanonicalError(
  body: unknown,
  fallbackStatus: number,
): { code: string; message: string; correlationId: string | null } {
  if (body && typeof body === "object") {
    const err = (body as CanonicalErrorEnvelope).error;
    if (err && typeof err === "object") {
      const code = typeof err.code === "string" ? err.code : `HTTP_${fallbackStatus}`;
      const message =
        typeof err.message === "string" && err.message.trim()
          ? err.message
          : `Request failed with status ${fallbackStatus}.`;
      const correlationId = typeof err.correlation_id === "string" ? err.correlation_id : null;
      return { code, message, correlationId };
    }
  }
  return {
    code: `HTTP_${fallbackStatus}`,
    message: `Request failed with status ${fallbackStatus}.`,
    correlationId: null,
  };
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

export interface RequestOptions {
  credentials?: ReviewerCredentials | null;
  signal?: AbortSignal;
}

export async function apiGet<T>(
  path: string,
  options: RequestOptions = {},
  validate?: (data: unknown) => data is T,
): Promise<T> {
  const baseUrl = getApiBaseUrl();
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.credentials) {
    headers["X-Reviewer-Key"] = options.credentials.reviewerKey;
    headers["X-Reviewer-ID"] = options.credentials.reviewerId;
  }

  let response: Response;
  try {
    response = await fetch(`${baseUrl}${path}`, {
      method: "GET",
      headers,
      signal: options.signal,
    });
  } catch (err) {
    if (isAbortError(err)) throw err;
    throw new ApiError({
      message: "Unable to reach the AgentGuard backend. Verify the server is running.",
      status: null,
      code: "BACKEND_UNAVAILABLE",
      kind: "network",
    });
  }

  const correlationHeader = response.headers.get("X-Correlation-ID");

  let parsedBody: unknown;
  try {
    parsedBody = await response.json();
  } catch {
    if (!response.ok) {
      const fallback = extractCanonicalError(null, response.status);
      throw new ApiError({
        message: fallback.message,
        status: response.status,
        code: fallback.code,
        kind: classifyStatus(response.status, fallback.code),
        correlationId: correlationHeader,
      });
    }
    throw new ApiError({
      message: "Received an invalid JSON response from the backend.",
      status: response.status,
      code: "INVALID_RESPONSE",
      kind: "invalid_response",
      correlationId: correlationHeader,
    });
  }

  if (!response.ok) {
    const parsed = extractCanonicalError(parsedBody, response.status);
    throw new ApiError({
      message: parsed.message,
      status: response.status,
      code: parsed.code,
      kind: classifyStatus(response.status, parsed.code),
      correlationId: parsed.correlationId ?? correlationHeader,
    });
  }

  if (validate && !validate(parsedBody)) {
    throw new ApiError({
      message: "Backend response did not match the expected schema.",
      status: response.status,
      code: "INVALID_RESPONSE",
      kind: "invalid_response",
      correlationId: correlationHeader,
    });
  }

  return parsedBody as T;
}
