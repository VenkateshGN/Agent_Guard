"""Validation and sanitization helpers for dashboard query filters and audit event data."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from app.core.exceptions import RequestValidationError
from app.modules.safety.secrets import _CREDENTIAL_VALUE_PATTERNS

DEFAULT_PAGE_LIMIT = 20
MAX_PAGE_LIMIT = 100
MAX_REASON_LENGTH = 500
REDACTED_PLACEHOLDER = "[REDACTED]"

_SAFE_EXTERNAL_REF_PATTERN = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_SAFE_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CONTROL_CHARS_PATTERN = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]+")

# Inline credential, token, and idempotency-key patterns for free-text reason sanitization.
# Reuses AgentGuard's safety secret patterns (excluding anchored-only Bearer/Basic entries,
# which are replaced below by inline variants that match inside full sentences).
_INLINE_REASON_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    *(
        pattern
        for name, pattern in _CREDENTIAL_VALUE_PATTERNS
        if name not in ("bearer_credential", "basic_credential")
    ),
    re.compile(r"\bbearer\s+\S{8,}", re.IGNORECASE),
    re.compile(r"\bbasic\s+[A-Za-z0-9+/=]{8,}", re.IGNORECASE),
    re.compile(r"\bag_exec_[0-9a-f]{16,}\b", re.IGNORECASE),
    re.compile(
        r"\b(api[_-]?key|reviewer[_-]?key|x-reviewer-key|authorization|password|passwd|"
        r"secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|session[_-]?token|"
        r"claim[_-]?token|idempotency[_-]?key|pepper|credential|token)"
        r"(\s*[:=]\s*)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s,;)\]]+)",
        re.IGNORECASE,
    ),
)

# Strict allowlist of safe keys permitted in dashboard audit_events.event_data responses.
# Explicitly excludes claim_token, idempotency_key, safe_summary, raw payloads, headers,
# credentials, and arbitrary exception messages.
_ALLOWED_AUDIT_KEYS: frozenset[str] = frozenset(
    {
        "action_id",
        "action_type",
        "approval_id",
        "approval_status",
        "attempt_id",
        "attempt_number",
        "attempt_status",
        "checked_fields",
        "decision_id",
        "discrepancies",
        "error_type",
        "evaluated_policy_count",
        "evaluated_policy_version",
        "execution_id",
        "external_reference",
        "final_effect",
        "new_action_state",
        "new_execution_status",
        "new_status",
        "outcome",
        "policy_decision",
        "previous_action_state",
        "previous_execution_status",
        "previous_status",
        "reason_code",
        "reason_codes",
        "reconciliation_outcome",
        "recovery_action",
        "risk_level",
        "risk_score",
        "trigger",
    }
)


def validate_date_range(
    created_from: datetime | None,
    created_to: datetime | None,
) -> tuple[datetime | None, datetime | None]:
    """Normalize optional date filters to UTC and reject inverted ranges."""
    start: datetime | None = None
    end: datetime | None = None
    if created_from is not None:
        start = (
            created_from.replace(tzinfo=UTC)
            if created_from.tzinfo is None
            else created_from.astimezone(UTC)
        )
    if created_to is not None:
        end = (
            created_to.replace(tzinfo=UTC)
            if created_to.tzinfo is None
            else created_to.astimezone(UTC)
        )
    if start is not None and end is not None and start > end:
        raise RequestValidationError(
            "created_from must not be later than created_to.",
            code="INVALID_DATE_RANGE",
        )
    return start, end


def sanitize_search_term(raw: str | None) -> str | None:
    """Trim optional search input and escape SQL LIKE wildcards."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > 128:
        raise RequestValidationError("Search query must be at most 128 characters.")
    return cleaned.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def sanitize_reason_text(raw: Any) -> str:
    """Redact credentials, tokens, and idempotency keys from recovery reason text.

    Read-side only: never modifies persisted database records. Preserves normal
    diagnostic and recovery explanations while capping output length.
    """
    if not isinstance(raw, str):
        return ""
    cleaned = _CONTROL_CHARS_PATTERN.sub(" ", raw).strip()
    if not cleaned:
        return ""
    for pattern in _INLINE_REASON_SECRET_PATTERNS:
        if pattern.groups >= 2:
            cleaned = pattern.sub(rf"\1\2{REDACTED_PLACEHOLDER}", cleaned)
        else:
            cleaned = pattern.sub(REDACTED_PLACEHOLDER, cleaned)
    if len(cleaned) > MAX_REASON_LENGTH:
        cleaned = f"{cleaned[: MAX_REASON_LENGTH - 1]}…"
    return cleaned


def sanitize_safe_ref(raw: Any) -> str | None:
    """Return an external reference only if it matches a safe identifier pattern."""
    if isinstance(raw, str) and _SAFE_EXTERNAL_REF_PATTERN.fullmatch(raw):
        return raw
    return None


def sanitize_audit_event_data(raw: Any) -> dict[str, Any]:
    """Project audit event_data through a strict allowlist (zero secrets or claim tokens)."""
    if not isinstance(raw, dict):
        return {}
    clean: dict[str, Any] = {}
    for key, value in raw.items():
        if key not in _ALLOWED_AUDIT_KEYS:
            continue
        if key == "external_reference":
            safe_ref = sanitize_safe_ref(value)
            if safe_ref is not None:
                clean[key] = safe_ref
            continue
        if key == "discrepancies" and isinstance(value, list):
            safe_disc = [
                {
                    "field_name": item["field_name"],
                    "reason_code": item["reason_code"],
                }
                for item in value[:20]
                if isinstance(item, dict)
                and isinstance(item.get("field_name"), str)
                and isinstance(item.get("reason_code"), str)
            ]
            clean[key] = safe_disc
            continue
        if key in ("checked_fields", "reason_codes") and isinstance(value, list):
            clean[key] = [
                item
                for item in value[:20]
                if isinstance(item, str) and _SAFE_TOKEN_PATTERN.fullmatch(item)
            ]
            continue
        if (
            isinstance(value, (bool, int, float))
            or value is None
            or (isinstance(value, str) and len(value) <= 128)
        ):
            clean[key] = value
    return clean
