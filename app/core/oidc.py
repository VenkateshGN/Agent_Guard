"""OIDC / JWT validation with strict algorithm allowlist and bounded JWKS caching.

Security invariants:
- Only asymmetric algorithms in the explicit allowlist (``RS256``, ``ES256``) are accepted.
- Never accepts ``none`` or symmetric ``HS*`` algorithms.
- Never trusts unverified claims or caller-supplied ``X-Reviewer-ID`` headers.
- Verified JWT ``sub`` is the sole source of reviewer identity.
- Never logs raw JWTs, Authorization headers, or JWKS responses.
- Enforces bounded JWKS cache TTL and minimum refresh cooldown to resist JWKS DoS.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from app.core.config import Settings, get_settings
from app.core.exceptions import AgentGuardError, AuthenticationError, AuthorizationError
from app.core.logging import get_logger
from app.core.rbac import ReviewerRole, parse_roles
from app.core.url_security import validate_outbound_url

logger = get_logger(__name__)

ALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset({"RS256", "ES256"})
ALLOWED_JWT_TYPES: frozenset[str] = frozenset({"JWT", "at+jwt"})
_JWK_KTY_FOR_ALG: dict[str, str] = {"RS256": "RSA", "ES256": "EC"}
MIN_RSA_KEY_BITS = 2048
MAX_JWT_LENGTH = 8192
MAX_JWKS_KEYS = 32
MAX_JWKS_RESPONSE_BYTES = 131_072  # 128 KiB bounded JWKS fetch (L-02/M-03).
_JWKS_STREAM_CHUNK_BYTES = 8192
_SUBJECT_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@:|/-]{1,119}$")


@dataclass(frozen=True, slots=True)
class VerifiedOIDCPrincipal:
    """Verified human/operator identity extracted strictly from a validated JWT."""

    subject: str
    roles: frozenset[ReviewerRole]


def _jwk_to_public_key(jwk: dict[str, Any]) -> tuple[str, Any] | None:
    """Convert a validated RSA (>= 2048-bit) or EC (P-256) JWK into a public key object."""
    kty = jwk.get("kty")
    use = jwk.get("use")
    if use is not None and use != "sig":
        return None
    kid = jwk.get("kid")
    if not isinstance(kid, str) or not kid.strip() or len(kid) > 128:
        return None
    jwk_alg = jwk.get("alg")
    if jwk_alg is not None:
        if not isinstance(jwk_alg, str) or jwk_alg not in ALLOWED_JWT_ALGORITHMS:
            return None
        if _JWK_KTY_FOR_ALG.get(jwk_alg) != kty:
            return None
    try:
        if kty == "RSA":
            pub_key = RSAAlgorithm.from_jwk(json.dumps(jwk))
            if not isinstance(pub_key, rsa.RSAPublicKey) or pub_key.key_size < MIN_RSA_KEY_BITS:
                return None
            return kid, pub_key
        if kty == "EC":
            pub_key = ECAlgorithm.from_jwk(json.dumps(jwk))
            if not isinstance(pub_key, ec.EllipticCurvePublicKey) or not isinstance(
                pub_key.curve, ec.SECP256R1
            ):
                return None
            return kid, pub_key
    except Exception:
        return None
    return None


def _parse_jwks_response_bounded(response: httpx.Response) -> dict[str, Any]:
    """Stream and parse a JWKS JSON document enforcing ``MAX_JWKS_RESPONSE_BYTES``."""
    response.raise_for_status()
    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            declared_size = int(content_length)
        except ValueError as exc:
            raise ValueError("Invalid JWKS Content-Length header.") from exc
        if declared_size < 0 or declared_size > MAX_JWKS_RESPONSE_BYTES:
            raise ValueError("JWKS response exceeds maximum allowed size.")

    buffer = bytearray()
    for chunk in response.iter_bytes(chunk_size=_JWKS_STREAM_CHUNK_BYTES):
        if not chunk:
            continue
        if len(buffer) + len(chunk) > MAX_JWKS_RESPONSE_BYTES:
            raise ValueError("JWKS response exceeds maximum allowed size.")
        buffer.extend(chunk)

    try:
        payload = json.loads(buffer.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid JWKS document format.") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
        raise ValueError("Invalid JWKS document format.")

    keys: dict[str, Any] = {}
    for entry in payload["keys"][:MAX_JWKS_KEYS]:
        if not isinstance(entry, dict):
            continue
        parsed = _jwk_to_public_key(entry)
        if parsed is not None:
            kid, pub_key = parsed
            keys[kid] = pub_key
    if not keys:
        raise ValueError("JWKS document contained no usable RSA/EC signing keys.")
    return keys


class JWKSCache:
    """Thread-safe, single-flight, bounded JWKS public-key cache with cooldown enforcement."""

    def __init__(
        self,
        *,
        jwks_url: str,
        ttl_seconds: int = 300,
        min_refresh_interval_seconds: int = 30,
        timeout_seconds: float = 5.0,
        http_client: httpx.Client | None = None,
        allow_http: bool = True,
    ) -> None:
        self._jwks_url = validate_outbound_url(
            jwks_url,
            name="oidc_jwks_url",
            allow_http=allow_http,
            allow_query=False,
        )
        self._ttl = ttl_seconds
        self._min_refresh = min_refresh_interval_seconds
        self._timeout = timeout_seconds
        self._http_client = http_client
        self._lock = threading.Lock()
        self._keys: dict[str, Any] = {}
        self._fetched_at: float = 0.0
        self._has_attempted_refresh: bool = False
        self._last_refresh_attempt: float = 0.0
        self._refresh_in_progress: bool = False
        self._refresh_event: threading.Event | None = None

    def _fetch_jwks(self) -> dict[str, Any]:
        if self._http_client is not None:
            with self._http_client.stream(
                "GET",
                self._jwks_url,
                timeout=self._timeout,
            ) as response:
                return _parse_jwks_response_bounded(response)
        with (
            httpx.Client(verify=True, follow_redirects=False, timeout=self._timeout) as client,
            client.stream("GET", self._jwks_url) as response,
        ):
            return _parse_jwks_response_bounded(response)

    def get_key(self, kid: str) -> Any | None:
        """Return the signing key for ``kid`` without holding the state lock during network I/O."""
        now = time.monotonic()
        with self._lock:
            cache_valid = bool(self._keys) and (now - self._fetched_at) < self._ttl
            cached_key = self._keys.get(kid) if cache_valid else None
            if cached_key is not None:
                return cached_key

            if self._refresh_in_progress:
                wait_event = self._refresh_event
                is_leader = False
            else:
                can_refresh = (not self._has_attempted_refresh) or (
                    (now - self._last_refresh_attempt) >= self._min_refresh
                )
                if not can_refresh:
                    return None
                self._refresh_in_progress = True
                wait_event = threading.Event()
                self._refresh_event = wait_event
                is_leader = True

        if not is_leader:
            if wait_event is not None:
                wait_event.wait(timeout=self._timeout + 1.0)
            after_wait = time.monotonic()
            with self._lock:
                cache_valid = bool(self._keys) and (after_wait - self._fetched_at) < self._ttl
                return self._keys.get(kid) if cache_valid else None

        refreshed: dict[str, Any] | None = None
        try:
            refreshed = self._fetch_jwks()
        except Exception as exc:
            logger.warning(
                "JWKS fetch failed (%s)",
                exc.__class__.__name__,
            )
        finally:
            completed_at = time.monotonic()
            with self._lock:
                self._has_attempted_refresh = True
                self._last_refresh_attempt = completed_at
                if refreshed is not None:
                    self._keys = refreshed
                    self._fetched_at = completed_at
                self._refresh_in_progress = False
                self._refresh_event = None
                wait_event.set()
                cache_valid = bool(self._keys) and (completed_at - self._fetched_at) < self._ttl
                result = self._keys.get(kid) if cache_valid else None
        return result


class OIDCVerifier:
    """Validates OIDC JWT access tokens against configured issuer, audience, and JWKS."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        jwks_cache: JWKSCache | None = None,
    ) -> None:
        self._settings = settings
        self._jwks_cache = jwks_cache
        self._cache_url: str | None = None
        self._lock = threading.Lock()

    def _get_settings(self) -> Settings:
        return self._settings if self._settings is not None else get_settings()

    def _get_jwks_cache(self, settings: Settings) -> JWKSCache:
        if self._jwks_cache is not None:
            return self._jwks_cache
        if not settings.oidc_jwks_url:
            raise AgentGuardError(
                "OIDC authentication is not configured.",
                code="OIDC_NOT_CONFIGURED",
                status_code=503,
            )
        with self._lock:
            if self._jwks_cache is None or self._cache_url != settings.oidc_jwks_url:
                self._jwks_cache = JWKSCache(
                    jwks_url=settings.oidc_jwks_url,
                    ttl_seconds=settings.oidc_jwks_cache_ttl_seconds,
                    min_refresh_interval_seconds=settings.oidc_jwks_min_refresh_interval_seconds,
                    timeout_seconds=settings.oidc_jwks_timeout_seconds,
                    allow_http=settings.app_env in ("development", "test"),
                )
                self._cache_url = settings.oidc_jwks_url
            return self._jwks_cache

    def verify_token(self, token: str) -> VerifiedOIDCPrincipal:
        """Verify a raw JWT string and return its verified subject and RBAC roles."""
        settings = self._get_settings()
        if not settings.oidc_issuer or not settings.oidc_audience or not settings.oidc_jwks_url:
            raise AgentGuardError(
                "OIDC authentication is not configured.",
                code="OIDC_NOT_CONFIGURED",
                status_code=503,
            )

        if (
            not token
            or len(token) > MAX_JWT_LENGTH
            or token.count(".") != 2
            or any(ord(ch) <= 32 or ord(ch) == 127 for ch in token)
        ):
            raise AuthenticationError("Invalid or malformed token.", code="INVALID_TOKEN")

        allowed_algs = tuple(
            alg for alg in settings.oidc_allowed_algorithms if alg in ALLOWED_JWT_ALGORITHMS
        )
        if not allowed_algs:
            raise AgentGuardError(
                "OIDC algorithms are not configured.",
                code="OIDC_NOT_CONFIGURED",
                status_code=503,
            )

        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("Invalid or malformed token.", code="INVALID_TOKEN") from exc

        typ = header.get("typ")
        if typ is not None and (not isinstance(typ, str) or typ not in ALLOWED_JWT_TYPES):
            raise AuthenticationError("Unsupported token type.", code="INVALID_TOKEN")

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in allowed_algs:
            raise AuthenticationError("Unsupported token algorithm.", code="INVALID_TOKEN")

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid.strip() or len(kid) > 128:
            raise AuthenticationError("Token signing key identifier missing.", code="INVALID_TOKEN")

        public_key = self._get_jwks_cache(settings).get_key(kid)
        if public_key is None:
            raise AuthenticationError("Unable to verify token signing key.", code="INVALID_TOKEN")

        try:
            claims = jwt.decode(
                token,
                key=public_key,
                algorithms=list(allowed_algs),
                issuer=settings.oidc_issuer,
                audience=settings.oidc_audience,
                leeway=settings.oidc_clock_skew_seconds,
                options={
                    "require": ["exp", "iat", "sub", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("Invalid or expired token.", code="INVALID_TOKEN") from exc

        subject = claims.get("sub")
        if not isinstance(subject, str) or not _SUBJECT_PATTERN.fullmatch(subject):
            raise AuthenticationError(
                "Token subject claim is missing or invalid.", code="INVALID_TOKEN"
            )

        roles = parse_roles(claims.get(settings.oidc_roles_claim))
        if roles is None:
            raise AuthorizationError(
                "Token does not contain valid AgentGuard role claims.",
                code="INSUFFICIENT_ROLE",
            )

        return VerifiedOIDCPrincipal(subject=subject, roles=roles)


_default_oidc_verifier = OIDCVerifier()


def get_oidc_verifier() -> OIDCVerifier:
    """Return the process-wide OIDCVerifier instance (overridable in tests)."""
    return _default_oidc_verifier
