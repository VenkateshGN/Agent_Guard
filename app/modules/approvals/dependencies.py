"""Isolated human-reviewer authentication dependencies for approval endpoints.

MVP security boundary & known limitations:
- Authenticates callers using ``X-Reviewer-Key`` matched against server-side ``REVIEWER_API_KEY``
  via SHA-256 digests and ``hmac.compare_digest()`` (constant-time, length-independent).
- Completely isolated from Agent Bearer API-key authentication (``Authorization`` is ignored).
- Shared-key auth with caller-asserted ``X-Reviewer-ID`` is an MVP control, NOT production-grade
  individual identity verification. Production deployments should migrate to OIDC/JWT + RBAC.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

from fastapi import Request

from app.core.config import get_settings
from app.core.exceptions import (
    AgentGuardError,
    AuthenticationError,
    RequestValidationError,
)
from app.core.logging import get_logger
from app.modules.gateway.dependencies import get_correlation_id

logger = get_logger(__name__)

MAX_REVIEWER_KEY_LENGTH = 512
_REVIEWER_ID_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@:-]{1,119}$")

_INVALID_REVIEWER_KEY_MESSAGE = "Invalid or missing reviewer credentials."
_INVALID_REVIEWER_KEY_CODE = "INVALID_REVIEWER_CREDENTIALS"


@dataclass(frozen=True, slots=True)
class AuthenticatedReviewer:
    """Verified reviewer context carrying only the validated reviewer identifier (never the key)."""

    reviewer_id: str


def _has_disallowed_chars(value: str) -> bool:
    """Return True if value contains whitespace or ASCII control characters (<= 0x20 or 0x7F)."""
    return any(ord(ch) <= 32 or ord(ch) == 127 for ch in value)


def _sha256_digest(value: str) -> bytes:
    """Hash a credential string to a fixed 32-byte digest before constant-time comparison."""
    return hashlib.sha256(value.encode("utf-8")).digest()


def _verify_reviewer_key(header_values: list[str], configured_key: str) -> bool:
    """Validate a single X-Reviewer-Key header against configured_key in constant time."""
    if len(header_values) != 1:
        return False
    supplied_key = header_values[0]
    if not supplied_key or len(supplied_key) > MAX_REVIEWER_KEY_LENGTH:
        return False
    if _has_disallowed_chars(supplied_key):
        return False
    supplied_digest = _sha256_digest(supplied_key)
    configured_digest = _sha256_digest(configured_key)
    return hmac.compare_digest(supplied_digest, configured_digest)


def _validate_reviewer_id(header_values: list[str]) -> str:
    """Validate a single X-Reviewer-ID header without echoing invalid input in errors."""
    if not header_values:
        raise RequestValidationError(
            "X-Reviewer-ID header is required.",
            code="VALIDATION_ERROR",
        )
    if len(header_values) > 1:
        raise RequestValidationError(
            "Multiple X-Reviewer-ID headers are not allowed.",
            code="VALIDATION_ERROR",
        )
    reviewer_id = header_values[0]
    if _has_disallowed_chars(reviewer_id) or not _REVIEWER_ID_PATTERN.fullmatch(reviewer_id):
        raise RequestValidationError(
            "Invalid X-Reviewer-ID header format.",
            code="VALIDATION_ERROR",
        )
    return reviewer_id


def get_authenticated_reviewer(request: Request) -> AuthenticatedReviewer:
    """Authenticate a human reviewer via X-Reviewer-Key and validate X-Reviewer-ID.

    Fail-closed invariants:
    - If ``REVIEWER_API_KEY`` is not configured, returns HTTP 503 ``REVIEWER_AUTH_NOT_CONFIGURED``.
    - Missing, duplicate, oversized, malformed, or wrong ``X-Reviewer-Key`` returns generic 401.
    - Never reads or accepts Agent ``Authorization: Bearer ...`` headers.
    - Never logs or echoes ``X-Reviewer-Key`` or malformed ``X-Reviewer-ID`` values.
    """
    settings = get_settings()
    if settings.reviewer_api_key is None:
        logger.warning(
            "Reviewer endpoint accessed while REVIEWER_API_KEY is not configured",
            extra={"correlation_id": get_correlation_id(request)},
        )
        raise AgentGuardError(
            "Reviewer authentication is not configured.",
            code="REVIEWER_AUTH_NOT_CONFIGURED",
            status_code=503,
        )

    configured_key = settings.reviewer_api_key.get_secret_value()
    if not _verify_reviewer_key(request.headers.getlist("x-reviewer-key"), configured_key):
        logger.info(
            "Rejected invalid reviewer authentication attempt",
            extra={"correlation_id": get_correlation_id(request)},
        )
        raise AuthenticationError(
            _INVALID_REVIEWER_KEY_MESSAGE,
            code=_INVALID_REVIEWER_KEY_CODE,
        )

    reviewer_id = _validate_reviewer_id(request.headers.getlist("x-reviewer-id"))
    return AuthenticatedReviewer(reviewer_id=reviewer_id)
