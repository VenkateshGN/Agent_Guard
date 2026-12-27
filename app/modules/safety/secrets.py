"""Token-normalized sensitive key and high-confidence credential value detection.

Never includes matched secret values or payload snippets in returned SafetyFinding objects.
"""

from __future__ import annotations

import re

from app.modules.safety.models import SafetyFinding

_CAMEL_BOUNDARY_1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_BOUNDARY_2 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_SEPARATOR_SPLIT = re.compile(r"[_\-.\s]+")

# Single normalized tokens that unambiguously denote credentials or regulated secrets.
_SENSITIVE_SINGLE_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secrets",
        "token",
        "authorization",
        "credential",
        "credentials",
        "cvv",
        "cvc",
        "ssn",
    }
)

# Multi-token consecutive sequences catching compound credential names without false positives.
_SENSITIVE_TOKEN_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("secret", "key"),
        ("private", "key"),
        ("signing", "key"),
        ("encryption", "key"),
        ("auth", "key"),
        ("access", "token"),
        ("refresh", "token"),
        ("id", "token"),
        ("auth", "token"),
        ("session", "token"),
        ("bearer", "token"),
        ("client", "secret"),
        ("card", "number"),
        ("credit", "card"),
    }
)

# Benign metric/metadata suffixes (e.g., token_count, key_count, max_tokens).
_BENIGN_SUFFIX_TOKENS = frozenset(
    {
        "count",
        "counts",
        "length",
        "len",
        "size",
        "limit",
        "enabled",
        "required",
    }
)

# High-confidence credential value patterns; only pattern name & path are emitted on match.
_CREDENTIAL_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("agentguard_api_key", re.compile(r"\bag_(?:dev|stg|prd)_[0-9a-f]{9}\.[A-Za-z0-9_\-]{16,}")),
    ("agentguard_key_prefix", re.compile(r"\bag_(?:dev|stg|prd)_[0-9a-f]{9}\b")),
    ("secret_key_prefix", re.compile(r"\b(?:(?:sk|rk)_(?:live|test)_|whsec_)[A-Za-z0-9_\-]{12,}")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[bp]-[A-Za-z0-9\-]{10,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    ("bearer_credential", re.compile(r"^\s*bearer\s+\S{8,}", re.IGNORECASE)),
    ("basic_credential", re.compile(r"^\s*basic\s+[A-Za-z0-9+/=]{8,}\s*$", re.IGNORECASE)),
)


def tokenize_field_name(key: str) -> tuple[str, ...]:
    """Split a field name on underscores, hyphens, dots, spaces, and camelCase boundaries."""
    step1 = _CAMEL_BOUNDARY_1.sub(r"\1_\2", key)
    step2 = _CAMEL_BOUNDARY_2.sub(r"\1_\2", step1)
    tokens = [part.lower() for part in _SEPARATOR_SPLIT.split(step2) if part]
    return tuple(tokens)


def is_sensitive_field_name(key: str) -> bool:
    """Return True when a field name represents a credential or sensitive secret.

    Avoids naive substring matching (e.g., 'author', 'monkey', 'token_count', 'key_count' pass).
    """
    tokens = tokenize_field_name(key)
    if not tokens:
        return False
    # Benign numeric/metadata metrics like token_count or key_count are not credentials.
    if len(tokens) >= 2 and tokens[-1] in _BENIGN_SUFFIX_TOKENS:
        return False
    if any(token in _SENSITIVE_SINGLE_TOKENS for token in tokens):
        return True
    return any((tokens[i], tokens[i + 1]) in _SENSITIVE_TOKEN_PAIRS for i in range(len(tokens) - 1))


def check_sensitive_key(key: str, path: str) -> SafetyFinding | None:
    """Return a safe SafetyFinding if the given object key looks sensitive."""
    if is_sensitive_field_name(key):
        return SafetyFinding(
            code="SENSITIVE_KEY_DETECTED",
            path=path,
            message="Field name indicates sensitive credential or secret data.",
        )
    return None


def check_sensitive_value(value: str, path: str) -> SafetyFinding | None:
    """Return a safe SafetyFinding if a string matches a high-confidence credential pattern."""
    for _, pattern in _CREDENTIAL_VALUE_PATTERNS:
        if pattern.search(value):
            return SafetyFinding(
                code="SENSITIVE_VALUE_DETECTED",
                path=path,
                message="Field value matches a credential or secret pattern.",
            )
    return None
