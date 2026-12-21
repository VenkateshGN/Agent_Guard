"""Unit tests for API key generation, 16-char prefix parsing, and HMAC verification."""

import hmac
import re

import pytest

from app.core.enums import AgentEnvironment, APIKeyHashAlgorithm
from app.core.security import (
    compute_api_key_hash,
    generate_api_key,
    parse_api_key_prefix,
    perform_dummy_key_check,
    verify_api_key_hash,
)

PEPPER_A = "alpha-test-pepper-value-minimum-32-characters-long"
PEPPER_B = "bravo-test-pepper-value-minimum-32-characters-long"


@pytest.mark.parametrize(
    ("env", "expected_tag"),
    [
        (AgentEnvironment.DEVELOPMENT, "dev"),
        (AgentEnvironment.STAGING, "stg"),
        (AgentEnvironment.PRODUCTION, "prd"),
    ],
)
def test_generate_api_key_uses_16_char_prefix_and_redacts_repr(
    env: AgentEnvironment,
    expected_tag: str,
) -> None:
    """Generated keys use ag_<env>_<9-hex>.<secret>, 16-char prefix, and hide raw_key in repr."""
    generated = generate_api_key(environment=env, pepper=PEPPER_A)

    assert len(generated.key_prefix) == 16
    assert re.fullmatch(rf"ag_{expected_tag}_[0-9a-f]{{9}}", generated.key_prefix)
    assert generated.raw_key.startswith(f"{generated.key_prefix}.")
    assert generated.hash_algorithm == APIKeyHashAlgorithm.HMAC_SHA256.value
    assert len(generated.key_hash) == 64
    assert generated.raw_key not in repr(generated)
    assert "[REDACTED]" in repr(generated)


def test_generated_keys_are_unique() -> None:
    """Consecutive generated API keys never repeat prefixes or secrets in practice."""
    first = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=PEPPER_A)
    second = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=PEPPER_A)

    assert first.raw_key != second.raw_key
    assert first.key_hash != second.key_hash


def test_hmac_sha512_supported() -> None:
    """HMAC-SHA512 produces a 128-char digest matching AgentAPIKey String(128)."""
    generated = generate_api_key(
        environment=AgentEnvironment.PRODUCTION,
        pepper=PEPPER_A,
        algorithm=APIKeyHashAlgorithm.HMAC_SHA512,
    )
    assert generated.hash_algorithm == APIKeyHashAlgorithm.HMAC_SHA512.value
    assert len(generated.key_hash) == 128
    assert verify_api_key_hash(
        generated.raw_key,
        generated.key_hash,
        pepper=PEPPER_A,
        algorithm=APIKeyHashAlgorithm.HMAC_SHA512,
    )


def test_parse_api_key_prefix_valid_and_malformed() -> None:
    """Prefix parser accepts valid keys and rejects malformed values without raising."""
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=PEPPER_A)
    assert parse_api_key_prefix(generated.raw_key) == generated.key_prefix

    assert parse_api_key_prefix("") is None
    assert parse_api_key_prefix("no-delimiter-key") is None
    assert parse_api_key_prefix("ag_dev_123456789.short") is None
    assert parse_api_key_prefix("ag_dev_12345678." + "x" * 43) is None  # only 8 hex chars
    assert parse_api_key_prefix("ag_prod_123456789." + "x" * 43) is None  # invalid env tag
    assert parse_api_key_prefix("ag_dev_123456789." + "x" * 20 + " " + "y" * 20) is None
    assert parse_api_key_prefix("ag_dev_123456789.part1.part2_" + "x" * 30) is None


def test_verify_api_key_hash_uses_pepper_and_constant_time_compare(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verification requires matching secret, pepper, and calls hmac.compare_digest."""
    generated = generate_api_key(AgentEnvironment.DEVELOPMENT, pepper=PEPPER_A)
    calls: list[tuple[str, str]] = []
    real_compare = hmac.compare_digest

    def spy_compare(a: str, b: str) -> bool:
        calls.append((a, b))
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy_compare)

    assert verify_api_key_hash(generated.raw_key, generated.key_hash, pepper=PEPPER_A) is True
    assert len(calls) == 1
    assert verify_api_key_hash(generated.raw_key, generated.key_hash, pepper=PEPPER_B) is False
    # Same prefix with a different secret must never verify.
    forged_key = f"{generated.key_prefix}.{'A' * 43}"
    assert verify_api_key_hash(forged_key, generated.key_hash, pepper=PEPPER_A) is False


def test_compute_and_verify_reject_short_pepper_or_bad_algorithm() -> None:
    """Weak peppers and unsupported algorithms fail fast."""
    with pytest.raises(ValueError, match="at least 32 characters"):
        compute_api_key_hash("ag_dev_123456789." + "x" * 43, pepper="short")

    with pytest.raises(ValueError, match="Unsupported API key hash algorithm"):
        compute_api_key_hash("ag_dev_123456789." + "x" * 43, pepper=PEPPER_A, algorithm="md5")

    assert verify_api_key_hash("raw", "not-empty", pepper="short") is False
    assert verify_api_key_hash("raw", "", pepper=PEPPER_A) is False


def test_perform_dummy_key_check_always_returns_false_and_compares(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dummy check executes hmac.compare_digest and always returns False."""
    called = False
    real_compare = hmac.compare_digest

    def spy_compare(a: str, b: str) -> bool:
        nonlocal called
        called = True
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy_compare)

    assert perform_dummy_key_check("ag_dev_123456789." + "x" * 43, pepper=PEPPER_A) is False
    assert called is True
