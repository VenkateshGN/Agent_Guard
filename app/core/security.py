"""Cryptographic API key generation, prefix parsing, and constant-time HMAC verification.

Design invariants:
- Raw API keys are returned exactly once at generation time and MUST never be persisted or logged.
- Format: ``ag_<env>_<9-hex-chars>.<43-url-safe-secret-chars>``
  where ``key_prefix`` is exactly 16 characters (fits ``agent_api_keys.key_prefix String(16)``).
- ``key_prefix`` is strictly a lookup hint, NOT an authentication factor. Always verify every
  candidate row with ``hmac.compare_digest()`` against the server-side peppered HMAC digest.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field

from app.core.enums import AgentEnvironment, APIKeyHashAlgorithm

_ENV_TAGS: dict[AgentEnvironment, str] = {
    AgentEnvironment.DEVELOPMENT: "dev",
    AgentEnvironment.STAGING: "stg",
    AgentEnvironment.PRODUCTION: "prd",
}

_API_KEY_DELIMITER = "."
_PREFIX_PATTERN = re.compile(r"^ag_(dev|stg|prd)_[0-9a-f]{9}$")
_MIN_SECRET_LENGTH = 32
_MIN_PEPPER_LENGTH = 32
_DUMMY_DIGEST_SHA256 = "0" * 64
_DUMMY_DIGEST_SHA512 = "0" * 128


@dataclass(frozen=True, slots=True)
class GeneratedAPIKey:
    """Result of generating a new agent API key.

    ``raw_key`` is masked in ``__repr__`` so accidental logging or tracebacks never leak it.
    """

    raw_key: str = field(repr=False)
    key_prefix: str
    key_hash: str
    hash_algorithm: str

    def __repr__(self) -> str:
        return (
            f"GeneratedAPIKey(key_prefix={self.key_prefix!r}, "
            f"hash_algorithm={self.hash_algorithm!r}, raw_key='[REDACTED]')"
        )


def _hash_function(algorithm: APIKeyHashAlgorithm | str):
    """Resolve an approved APIKeyHashAlgorithm enum/string to a hashlib constructor."""
    alg_value = algorithm.value if isinstance(algorithm, APIKeyHashAlgorithm) else algorithm
    if alg_value == APIKeyHashAlgorithm.HMAC_SHA256.value:
        return hashlib.sha256, APIKeyHashAlgorithm.HMAC_SHA256.value
    if alg_value == APIKeyHashAlgorithm.HMAC_SHA512.value:
        return hashlib.sha512, APIKeyHashAlgorithm.HMAC_SHA512.value
    raise ValueError(f"Unsupported API key hash algorithm: {alg_value!r}")


def _validate_pepper(pepper: str) -> bytes:
    """Validate server-side pepper length and return UTF-8 bytes."""
    if not isinstance(pepper, str) or len(pepper) < _MIN_PEPPER_LENGTH:
        raise ValueError(f"API key pepper must be at least {_MIN_PEPPER_LENGTH} characters.")
    return pepper.encode("utf-8")


def generate_api_key(
    environment: AgentEnvironment | str,
    pepper: str,
    algorithm: APIKeyHashAlgorithm = APIKeyHashAlgorithm.HMAC_SHA256,
) -> GeneratedAPIKey:
    """Generate a CSPRNG agent API key, its 16-char lookup prefix, and its peppered HMAC digest."""
    env = (
        environment if isinstance(environment, AgentEnvironment) else AgentEnvironment(environment)
    )
    env_tag = _ENV_TAGS[env]
    # 5 random bytes -> 10 hex chars; slice to 9 so "ag_<3>_<9>" is exactly 16 chars.
    random_hex = secrets.token_bytes(5).hex()[:9]
    key_prefix = f"ag_{env_tag}_{random_hex}"
    # 256 bits of CSPRNG entropy (43 URL-safe base64 chars without padding).
    secret_part = secrets.token_urlsafe(32)
    raw_key = f"{key_prefix}{_API_KEY_DELIMITER}{secret_part}"

    key_hash = compute_api_key_hash(raw_key=raw_key, pepper=pepper, algorithm=algorithm)
    _, alg_value = _hash_function(algorithm)

    return GeneratedAPIKey(
        raw_key=raw_key,
        key_prefix=key_prefix,
        key_hash=key_hash,
        hash_algorithm=alg_value,
    )


def parse_api_key_prefix(raw_key: str) -> str | None:
    """Safely extract and validate the 16-char lookup prefix from a raw API key.

    Returns ``None`` for malformed keys without raising or exposing key material.
    """
    if not isinstance(raw_key, str):
        return None
    if raw_key.count(_API_KEY_DELIMITER) != 1:
        return None
    prefix, secret_part = raw_key.split(_API_KEY_DELIMITER, maxsplit=1)
    if not _PREFIX_PATTERN.fullmatch(prefix):
        return None
    if len(secret_part) < _MIN_SECRET_LENGTH or any(ch.isspace() for ch in secret_part):
        return None
    return prefix


def compute_api_key_hash(
    raw_key: str,
    pepper: str,
    algorithm: APIKeyHashAlgorithm | str = APIKeyHashAlgorithm.HMAC_SHA256,
) -> str:
    """Compute the lowercase hex HMAC digest of a raw API key using the server-side pepper."""
    if not isinstance(raw_key, str) or not raw_key:
        raise ValueError("API key must be a non-empty string.")
    pepper_bytes = _validate_pepper(pepper)
    digest_fn, _ = _hash_function(algorithm)
    return hmac.new(pepper_bytes, raw_key.encode("utf-8"), digest_fn).hexdigest()


def verify_api_key_hash(
    raw_key: str,
    stored_hash: str,
    pepper: str,
    algorithm: APIKeyHashAlgorithm | str = APIKeyHashAlgorithm.HMAC_SHA256,
) -> bool:
    """Verify a raw API key against a stored HMAC hex digest using constant-time comparison."""
    if not isinstance(stored_hash, str) or not stored_hash:
        return False
    try:
        computed = compute_api_key_hash(raw_key=raw_key, pepper=pepper, algorithm=algorithm)
    except ValueError:
        return False
    return hmac.compare_digest(computed, stored_hash)


def perform_dummy_key_check(
    raw_key: str,
    pepper: str,
    algorithm: APIKeyHashAlgorithm | str = APIKeyHashAlgorithm.HMAC_SHA256,
) -> bool:
    """Perform a constant-time dummy HMAC check when no candidate prefix rows exist.

    Helps keep response timing closer between unknown-prefix and wrong-secret requests.
    Always returns ``False``.
    """
    _, alg_value = _hash_function(algorithm)
    dummy = (
        _DUMMY_DIGEST_SHA512
        if alg_value == APIKeyHashAlgorithm.HMAC_SHA512.value
        else _DUMMY_DIGEST_SHA256
    )
    computed = compute_api_key_hash(raw_key=raw_key, pepper=pepper, algorithm=algorithm)
    hmac.compare_digest(computed, dummy)
    return False
