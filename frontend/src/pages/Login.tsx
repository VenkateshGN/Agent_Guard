import { AlertCircle, Lock, ShieldCheck, UserCheck } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAuth } from "../hooks/useAuth";

export function Login() {
  const { login, lastError } = useAuth();
  const [reviewerId, setReviewerId] = useState("");
  const [reviewerKey, setReviewerKey] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);
    setErrorCode(null);

    if (!reviewerId.trim() || !reviewerKey.trim()) {
      setErrorMessage("Both Reviewer ID and Reviewer Key are required.");
      setErrorCode("VALIDATION_ERROR");
      return;
    }

    setSubmitting(true);
    try {
      await login(reviewerKey, reviewerId);
      setReviewerKey("");
    } catch (error) {
      if (error instanceof ApiError) {
        setErrorCode(error.code);
        if (error.kind === "config") {
          setErrorMessage(
            "Reviewer authentication is not configured on the backend (HTTP 503). Configure REVIEWER_API_KEY and restart the server.",
          );
        } else if (error.kind === "auth") {
          setErrorMessage("Invalid reviewer credentials (HTTP 401). Check your Reviewer Key.");
        } else if (error.kind === "validation") {
          setErrorMessage(
            "Invalid Reviewer ID format. Use 2–120 characters starting with a letter or digit (letters, digits, ., _, @, :, -).",
          );
        } else if (error.kind === "network") {
          setErrorMessage(
            "Cannot reach the AgentGuard backend. Verify the FastAPI server is running.",
          );
        } else {
          setErrorMessage(error.message);
        }
      } else {
        setErrorMessage("Authentication failed due to an unexpected error.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const activeError = errorMessage ?? lastError;

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-border bg-surface p-8 shadow-2xl">
        <div className="mb-6 flex flex-col items-center text-center">
          <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-indigo-500/40 bg-indigo-500/15 text-indigo-300">
            <ShieldCheck className="h-7 w-7" aria-hidden="true" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-100">
            AgentGuard Dashboard
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Administrative observability &amp; safety control plane (read-only)
          </p>
        </div>

        {activeError && (
          <div
            className="mb-5 flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-100"
            role="alert"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <div>
              <p>{activeError}</p>
              {errorCode && (
                <p className="mt-1 font-mono text-[11px] text-red-200/80">code: {errorCode}</p>
              )}
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="reviewer-id"
              className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-300"
            >
              <UserCheck className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              Reviewer ID
            </label>
            <input
              id="reviewer-id"
              name="reviewerId"
              type="text"
              autoComplete="username"
              value={reviewerId}
              onChange={(e) => setReviewerId(e.target.value)}
              placeholder="ops-reviewer"
              required
              className="w-full rounded-lg border border-border bg-card px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="reviewer-key"
              className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-300"
            >
              <Lock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
              Reviewer Key
            </label>
            <input
              id="reviewer-key"
              name="reviewerKey"
              type="password"
              autoComplete="current-password"
              value={reviewerKey}
              onChange={(e) => setReviewerKey(e.target.value)}
              placeholder="Enter REVIEWER_API_KEY"
              required
              className="w-full rounded-lg border border-border bg-card px-3 py-2 font-mono text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="mt-2 inline-flex w-full items-center justify-center rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? "Verifying session…" : "Sign in"}
          </button>
        </form>

        <div className="mt-6 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3 text-[11px] leading-relaxed text-amber-200/90">
          <strong className="font-semibold">MVP authentication notice:</strong> Credentials are kept
          strictly in memory for this tab only (never stored in <code>localStorage</code> or URLs).
          The backend currently uses shared <code>REVIEWER_API_KEY</code> authentication with
          caller-asserted <code>X-Reviewer-ID</code>. Production deployments should migrate to
          OIDC/JWT + RBAC.
        </div>
      </div>
    </div>
  );
}
