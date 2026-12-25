"""Centralized secret redaction shared by logging, telemetry, and worker error handling.

NOTE: Regex- and key-based redaction is defense-in-depth and CANNOT guarantee detection of
every arbitrary secret format. Callers must still avoid placing credentials, raw payloads,
or internal idempotency keys into log messages, span attributes, or error summaries.
"""

from __future__ import annotations

import logging
import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "authorization",
    "api_key",
    "apikey",
    "x-reviewer-key",
    "reviewer_key",
    "secret",
    "password",
    "passwd",
    "pepper",
    "token",
    "cookie",
    "set-cookie",
    "session",
    "idempotency",
    "card_number",
    "cvv",
    "cvc",
    "pan",
    "iban",
    "credential",
)

SECRET_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ag_(?:dev|stg|prd)_[A-Za-z0-9._-]+"),
    re.compile(r"(?:sk|rk)_(?:test|live)_[A-Za-z0-9_-]+"),
    re.compile(r"whsec_[A-Za-z0-9_-]+"),
    re.compile(r"Bearer\s+\S+", re.IGNORECASE),
    re.compile(r"Basic\s+\S+", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(r"postgresql(?:\+\w+)?://\S+", re.IGNORECASE),
    re.compile(r"rediss?://\S+", re.IGNORECASE),
    re.compile(r"(?i)(?:password|passwd|secret|api_key|token|cookie)=[^\s&;\"']+"),
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a mapping/attribute key name suggests sensitive credential/PII data."""
    lowered = key.strip().lower().replace(" ", "_")
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def redact_string(value: str) -> str:
    """Apply conservative regex redaction to a string value."""
    result = value
    for pattern in SECRET_REDACTION_PATTERNS:
        result = pattern.sub(REDACTED, result)
    return result


def redact_value(value: Any, *, key: str | None = None, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and string patterns without raising errors."""
    if _depth > 6:
        return "[TRUNCATED]"
    if key is not None and is_sensitive_key(key):
        return REDACTED
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, dict):
        return {str(k): redact_value(v, key=str(k), _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(item, _depth=_depth + 1) for item in value]
    return value


class SecretRedactionFilter(logging.Filter):
    """Best-effort logging filter that redacts messages and extra fields before emission."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = redact_string(rendered)
            record.args = ()
            for key in list(record.__dict__.keys()):
                if key.startswith("_") or key in (
                    "msg",
                    "args",
                    "levelname",
                    "levelno",
                    "name",
                    "pathname",
                    "filename",
                    "module",
                    "lineno",
                    "funcName",
                    "created",
                    "msecs",
                    "relativeCreated",
                    "thread",
                    "threadName",
                    "process",
                    "processName",
                    "exc_info",
                    "exc_text",
                    "stack_info",
                    "taskName",
                ):
                    continue
                record.__dict__[key] = redact_value(record.__dict__[key], key=key)
        except Exception:  # noqa: BLE001 — logging must never break business logic
            pass
        return True
