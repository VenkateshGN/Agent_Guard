"""Isolated human-reviewer authentication & RBAC dependencies.

Supports phased migration via ``REVIEWER_AUTH_MODE``:
- ``legacy_shared_key``: existing MVP ``X-Reviewer-Key`` + ``X-Reviewer-ID`` (grants legacy
  ADMIN role for backward compatibility; NOT individual identity verification).
- ``hybrid``: accepts verified OIDC JWT (``Authorization: Bearer <jwt>``) OR legacy shared key.
  An invalid JWT NEVER falls back to legacy shared-key authentication.
- ``oidc``: requires verified OIDC JWT strictly; legacy shared-key headers are rejected and
  caller-supplied ``X-Reviewer-ID`` is never trusted as identity proof.

Invariants:
- Agent API keys (``ag_(dev|stg|prd)_...``) are ALWAYS rejected on reviewer endpoints.
- Never logs raw API keys, JWTs, Authorization headers, or malformed X-Reviewer-ID values.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import NoReturn

from fastapi import Depends, Request

from app.core.config import get_settings
from app.core.exceptions import (
    AgentGuardError,
    AuthenticationError,
    AuthorizationError,
    RequestValidationError,
)
from app.core.logging import get_logger
from app.core.oidc import get_oidc_verifier
from app.core.rate_limit.dependencies import check_auth_failure_limit
from app.core.rate_limit.policies import RateLimitScope
from app.core.rbac import Permission, ReviewerRole, has_permission
from app.modules.gateway.dependencies import get_correlation_id

logger = get_logger(__name__)

MAX_REVIEWER_KEY_LENGTH = 512
_REVIEWER_ID_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@:-]{1,119}$")
_AGENT_API_KEY_PREFIX_PATTERN = re.compile(r"^ag_(?:dev|stg|prd)_")

_INVALID_REVIEWER_KEY_MESSAGE = "Invalid or missing reviewer credentials."
_INVALID_REVIEWER_KEY_CODE = "INVALID_REVIEWER_CREDENTIALS"


@dataclass(frozen=True, slots=True)
class AuthenticatedReviewer:
    """Verified reviewer context carrying identity (never secrets) and RBAC roles."""

    reviewer_id: str
    roles: frozenset[ReviewerRole] = frozenset({ReviewerRole.ADMIN})
    auth_method: str = "legacy_shared_key"


def is_agent_api_key_token(token: str) -> bool:
    """Return True if a raw Bearer token carries an AgentGuard agent API-key prefix."""
    return bool(_AGENT_API_KEY_PREFIX_PATTERN.match(token))


def extract_bearer_token_optional(request: Request) -> str | None:
    """Extract a single strict Bearer token if an Authorization header is present."""
    headers = request.headers.getlist("authorization")
    if not headers:
        return None
    if len(headers) != 1:
        raise AuthenticationError(_INVALID_REVIEWER_KEY_MESSAGE, code=_INVALID_REVIEWER_KEY_CODE)
    authorization = headers[0]
    if not authorization or any(ord(ch) < 32 or ord(ch) == 127 for ch in authorization):
        raise AuthenticationError(_INVALID_REVIEWER_KEY_MESSAGE, code=_INVALID_REVIEWER_KEY_CODE)
    parts = authorization.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise AuthenticationError(_INVALID_REVIEWER_KEY_MESSAGE, code=_INVALID_REVIEWER_KEY_CODE)
    if _has_disallowed_chars(parts[1]):
        raise AuthenticationError(_INVALID_REVIEWER_KEY_MESSAGE, code=_INVALID_REVIEWER_KEY_CODE)
    return parts[1]


def extract_dual_auth_bearer_token(request: Request, *, mode: str) -> str | None:
    """Validate dual-auth header combinations and return Bearer token if present.

    Returns ``None`` only when legacy reviewer headers (``X-Reviewer-Key`` /
    ``X-Reviewer-ID``) are present without an ``Authorization`` header. Missing,
    ambiguous, duplicate, or malformed headers are throttled via
    ``check_auth_failure_limit`` before raising ``AuthenticationError``.
    """
    has_auth = bool(request.headers.getlist("authorization"))
    has_legacy_key = bool(request.headers.getlist("x-reviewer-key"))
    has_legacy_id = bool(request.headers.getlist("x-reviewer-id"))
    has_reviewer_headers = has_legacy_key or has_legacy_id

    if has_auth and has_legacy_key:
        check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
        raise AuthenticationError(
            "Provide either Bearer authentication or reviewer key headers, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )
    if has_auth and has_legacy_id and mode != "oidc":
        check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
        raise AuthenticationError(
            "Provide either agent Bearer authentication or reviewer authentication, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )

    if has_auth:
        try:
            token = extract_bearer_token_optional(request)
        except AuthenticationError:
            check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
            raise
        if token is None:
            check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
            raise AuthenticationError(
                _INVALID_REVIEWER_KEY_MESSAGE, code=_INVALID_REVIEWER_KEY_CODE
            )
        return token

    if has_reviewer_headers:
        return None

    check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
    raise AuthenticationError(
        "Authentication credentials are required.",
        code="AUTHENTICATION_REQUIRED",
    )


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


def _fail_reviewer_auth(
    request: Request,
    message: str = _INVALID_REVIEWER_KEY_MESSAGE,
    code: str = _INVALID_REVIEWER_KEY_CODE,
) -> NoReturn:
    check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
    raise AuthenticationError(message, code=code)


def _authenticate_legacy_shared_key(request: Request) -> AuthenticatedReviewer:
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
        _fail_reviewer_auth(request)

    reviewer_id = _validate_reviewer_id(request.headers.getlist("x-reviewer-id"))
    return AuthenticatedReviewer(
        reviewer_id=reviewer_id,
        roles=frozenset({ReviewerRole.ADMIN}),
        auth_method="legacy_shared_key",
    )


def _authenticate_oidc_bearer(request: Request, token: str) -> AuthenticatedReviewer:
    # Agent API keys are NEVER accepted on reviewer endpoints.
    if is_agent_api_key_token(token):
        _fail_reviewer_auth(request)
    try:
        principal = get_oidc_verifier().verify_token(token)
    except AuthenticationError:
        check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
        raise
    return AuthenticatedReviewer(
        reviewer_id=principal.subject,
        roles=principal.roles,
        auth_method="oidc",
    )


def get_authenticated_reviewer(request: Request) -> AuthenticatedReviewer:
    """Authenticate a human reviewer according to ``REVIEWER_AUTH_MODE``."""
    settings = get_settings()
    mode = settings.reviewer_auth_mode
    has_auth = bool(request.headers.getlist("authorization"))
    has_legacy_key = bool(request.headers.getlist("x-reviewer-key"))
    has_legacy_id = bool(request.headers.getlist("x-reviewer-id"))

    if mode == "legacy_shared_key":
        # Preserve exact legacy behavior: ignore Authorization header and require X-Reviewer-Key.
        return _authenticate_legacy_shared_key(request)

    if mode == "oidc":
        if has_legacy_key:
            _fail_reviewer_auth(
                request,
                "Legacy X-Reviewer-Key authentication is disabled in OIDC mode.",
            )
        try:
            token = extract_bearer_token_optional(request)
        except AuthenticationError:
            check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
            raise
        if token is None:
            _fail_reviewer_auth(request)
        # X-Reviewer-ID is intentionally ignored; verified JWT `sub` is the sole identity.
        return _authenticate_oidc_bearer(request, token)

    # mode == "hybrid"
    if has_auth and (has_legacy_key or has_legacy_id):
        _fail_reviewer_auth(
            request,
            "Provide either OIDC Bearer authentication or legacy reviewer headers, not both.",
            code="AMBIGUOUS_AUTH_HEADERS",
        )
    if has_auth:
        try:
            token = extract_bearer_token_optional(request)
        except AuthenticationError:
            check_auth_failure_limit(scope=RateLimitScope.AUTH_FAILURE_REVIEWER, request=request)
            raise
        if token is None:
            _fail_reviewer_auth(request)
        # No fallback to legacy shared key if JWT validation fails.
        return _authenticate_oidc_bearer(request, token)
    if has_legacy_key or has_legacy_id:
        logger.warning(
            "Deprecated legacy X-Reviewer-Key authentication used in hybrid mode",
            extra={"correlation_id": get_correlation_id(request)},
        )
        return _authenticate_legacy_shared_key(request)

    _fail_reviewer_auth(request)


def require_permission(permission: Permission) -> Callable[..., AuthenticatedReviewer]:
    """Return a FastAPI dependency enforcing both reviewer authentication and RBAC."""

    def _dependency(
        reviewer: AuthenticatedReviewer = Depends(get_authenticated_reviewer),
    ) -> AuthenticatedReviewer:
        if not has_permission(reviewer.roles, permission):
            raise AuthorizationError(
                "Insufficient role permissions for this operation.",
                code="INSUFFICIENT_ROLE",
            )
        return reviewer

    return _dependency
