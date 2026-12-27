"""Shared pagination bounds and deterministic offset validation (Week 9 Step 9C M-07)."""

from __future__ import annotations

from app.core.exceptions import RequestValidationError

MAX_PAGE_OFFSET = 10_000


def validate_page_offset(offset: int) -> None:
    """Validate pagination offset is a non-boolean integer within [0, MAX_PAGE_OFFSET]."""
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise RequestValidationError(
            "offset must be an integer.",
            code="VALIDATION_ERROR",
        )
    if offset < 0 or offset > MAX_PAGE_OFFSET:
        raise RequestValidationError(
            f"offset must be between 0 and {MAX_PAGE_OFFSET}.",
            code="VALIDATION_ERROR",
        )
