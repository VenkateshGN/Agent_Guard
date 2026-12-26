// Defense-in-depth client-side redaction. Backend DTOs already enforce strict allowlists;
// this ensures accidentally present sensitive keys are never rendered in metadata viewers.

const SENSITIVE_KEY_PATTERN =
  /(api_?key|key_?hash|key_?prefix|pepper|reviewer_?key|authorization|password|secret|claim_?token|idempotency_?key|access_?token|refresh_?token|credential|cookie)/i;

export const REDACTED_VALUE = "[REDACTED]";

export function redactSensitive(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(redactSensitive);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        out[key] = REDACTED_VALUE;
      } else {
        out[key] = redactSensitive(entry);
      }
    }
    return out;
  }
  return value;
}

const INLINE_SECRET_PATTERNS: RegExp[] = [
  /\bag_(?:dev|stg|prd|prod)_[0-9a-f]{9}\.[A-Za-z0-9_-]{16,}/gi,
  /\bag_(?:dev|stg|prd|prod)_[0-9a-f]{9}\b/gi,
  /\bag_exec_[A-Za-z0-9_-]{8,}\b/gi,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9_-]{12,}/gi,
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/gi,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bbearer\s+\S{8,}/gi,
  /\bbasic\s+[A-Za-z0-9+/=]{8,}/gi,
  /\b(api[_-]?key|reviewer[_-]?key|x-reviewer-key|authorization|password|passwd|secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|claim[_-]?token|idempotency[_-]?key|pepper|credential|token)(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;)\]]+)/gi,
];

export function redactSensitiveText(text: string | null | undefined): string {
  if (!text) return "";
  let out = text;
  for (const pattern of INLINE_SECRET_PATTERNS) {
    out = out.replace(pattern, (...args: string[]) => {
      if (args.length >= 4 && typeof args[1] === "string" && typeof args[2] === "string") {
        return `${args[1]}${args[2]}${REDACTED_VALUE}`;
      }
      return REDACTED_VALUE;
    });
  }
  return out;
}

export function formatSafeJson(value: unknown): string {
  try {
    return JSON.stringify(redactSensitive(value), null, 2);
  } catch {
    return "{}";
  }
}
