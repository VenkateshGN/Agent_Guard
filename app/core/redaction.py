"""Centralized secret redaction shared by logging, telemetry, and worker error handling.

NOTE: Regex- and key-based redaction is defense-in-depth and CANNOT guarantee detection of
every arbitrary secret format. Callers must still avoid placing credentials, raw payloads,
or internal idempotency keys into log messages, span attributes, or error summaries.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "authorization",
    "api_key",
    "apikey",
    "x_reviewer_key",
    "reviewer_key",
    "secret",
    "password",
    "passwd",
    "pepper",
    "token",
    "cookie",
    "set_cookie",
    "session",
    "idempotency",
    "card_number",
    "cvv",
    "cvc",
    "iban",
    "credential",
)
_SENSITIVE_EXACT_TOKENS: frozenset[str] = frozenset({"pan"})
_TOKEN_SPLIT_PATTERN = re.compile(r"[^a-z0-9]+")

SECRET_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        r"(?:[\s\S]{0,16384}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|[^\r\n]*)"
    ),
    re.compile(r"ag_(?:dev|stg|prd)_[A-Za-z0-9._-]+"),
    re.compile(r"\bag_exec_[0-9a-f]{16,}\b", re.IGNORECASE),
    re.compile(r"(?:sk|rk)_(?:test|live)_[A-Za-z0-9_-]+"),
    re.compile(r"whsec_[A-Za-z0-9_-]+"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[bp]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"Bearer\s+\S+", re.IGNORECASE),
    re.compile(r"Basic\s+\S+", re.IGNORECASE),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    re.compile(
        r"(?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?|amqps?|rediss?)://\S+",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b([A-Za-z0-9_-]{0,64}(?:api[_-]?key|reviewer[_-]?key|x-reviewer-key|x-api-key|"
        r"authorization|password|passwd|secret|access[_-]?token|refresh[_-]?token|"
        r"auth[_-]?token|session[_-]?token|claim[_-]?token|idempotency[_-]?key|"
        r"pepper|credential|cookie|token))"
        r"([\"']?\s*[:=]\s*)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s&;,)\]}]+)",
        re.IGNORECASE,
    ),
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a mapping/attribute key name suggests sensitive credential/PII data."""
    lowered = key.strip().lower().replace(" ", "_").replace("-", "_")
    if any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS):
        return True
    tokens = [tok for tok in _TOKEN_SPLIT_PATTERN.split(lowered) if tok]
    return any(tok in _SENSITIVE_EXACT_TOKENS for tok in tokens)


def redact_string(value: str) -> str:
    """Apply conservative regex redaction to a string value."""
    result = value
    for pattern in SECRET_REDACTION_PATTERNS:
        if pattern.groups >= 2:
            result = pattern.sub(rf"\1\2{REDACTED}", result)
        else:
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
    if isinstance(value, bytes):
        return redact_string(value.decode("utf-8", errors="replace"))
    if isinstance(value, Mapping):
        return {str(k): redact_value(v, key=str(k), _depth=_depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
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
            if isinstance(record.exc_text, str) and record.exc_text:
                record.exc_text = redact_string(record.exc_text)
        except Exception:  # noqa: BLE001 — logging must never break business logic
            pass
        return True
