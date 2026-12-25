"""Bounded exponential backoff, jitter, error sanitization, and worker error classes."""

from __future__ import annotations

import random
import re

from app.core.redaction import redact_string

MAX_ERROR_CODE_LENGTH = 64
MAX_ERROR_SUMMARY_LENGTH = 512


class TransientJobError(RuntimeError):
    """Raised for retryable infrastructure/provider errors during background job processing."""

    def __init__(self, code: str, summary: str) -> None:
        self.code = sanitize_error_code(code)
        self.summary = sanitize_error_summary(summary)
        super().__init__(self.summary)


class PermanentJobError(RuntimeError):
    """Raised for non-retryable configuration, authorization, or invalid-state errors."""

    def __init__(self, code: str, summary: str) -> None:
        self.code = sanitize_error_code(code)
        self.summary = sanitize_error_summary(summary)
        super().__init__(self.summary)


class CancelJobSignal(Exception):  # noqa: N818
    """Signals that the referenced business record is no longer eligible for this job."""

    def __init__(self, reason_code: str, summary: str) -> None:
        self.reason_code = sanitize_error_code(reason_code)
        self.summary = sanitize_error_summary(summary)
        super().__init__(self.summary)


def sanitize_error_code(raw_code: str) -> str:
    """Clamp error code to safe uppercase identifier chars (<= 64 chars)."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_code.strip())
    if not cleaned:
        return "WORKER_ERROR"
    return cleaned[:MAX_ERROR_CODE_LENGTH].upper()


def sanitize_error_summary(raw_summary: str) -> str:
    """Redact credentials/URLs/tokens via centralized redactor and bound to <= 512 chars."""
    text = redact_string(" ".join(raw_summary.split()))
    if len(text) > MAX_ERROR_SUMMARY_LENGTH:
        return text[: MAX_ERROR_SUMMARY_LENGTH - 3] + "..."
    return text


def compute_retry_delay_seconds(
    *,
    attempt: int,
    base_seconds: float,
    max_seconds: float,
    jitter_ratio: float = 0.2,
    rng: random.Random | None = None,
) -> float:
    """Compute bounded exponential backoff with non-negative bounded jitter.

    Formula: ``delay = min(base * 2^(attempt - 1), maximum) + jitter`` where
    ``0 <= jitter <= base_capped * jitter_ratio``.
    """
    if attempt < 1:
        raise ValueError("attempt must be >= 1")
    if base_seconds <= 0 or max_seconds < base_seconds:
        raise ValueError("Invalid backoff bounds: require 0 < base_seconds <= max_seconds")
    if not (0.0 <= jitter_ratio <= 1.0):
        raise ValueError("jitter_ratio must be in [0.0, 1.0]")

    exponent = min(attempt - 1, 30)
    capped = min(base_seconds * (2.0**exponent), max_seconds)
    generator = rng if rng is not None else random.SystemRandom()
    jitter = generator.uniform(0.0, capped * jitter_ratio) if jitter_ratio > 0 else 0.0
    return capped + jitter
