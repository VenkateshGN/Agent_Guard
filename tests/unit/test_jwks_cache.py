"""Unit & concurrency tests for Week 9 Step 9C Phase 3B-1 (M-03 JWKS Cache)."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.core.oidc import MAX_JWKS_RESPONSE_BYTES, JWKSCache

_JWKS_URL = "https://idp.example.test/.well-known/jwks.json"


def _rsa_jwk(kid: str) -> dict:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    return jwk


def test_jwks_initial_fetch_and_failed_initial_fetch_enforces_cooldown() -> None:
    hits = 0

    def fail_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal hits
        hits += 1
        return httpx.Response(503, text="unavailable")

    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        ttl_seconds=300,
        min_refresh_interval_seconds=30,
        http_client=httpx.Client(transport=httpx.MockTransport(fail_handler)),
    )

    # Initial fetch executes, fails closed (returns None), and activates cooldown.
    assert cache.get_key("k1") is None
    assert hits == 1
    assert cache.get_key("k1") is None
    assert cache.get_key("other-kid") is None
    assert hits == 1

    # After cooldown expires, a retry is permitted.
    cache._last_refresh_attempt = time.monotonic() - 31.0
    assert cache.get_key("k1") is None
    assert hits == 2


def test_jwks_cached_key_lookup_does_not_block_during_unknown_kid_refresh() -> None:
    jwk1 = _rsa_jwk("k1")
    jwk2 = _rsa_jwk("k2")
    refresh_started = threading.Event()
    allow_refresh_finish = threading.Event()
    fetch_count = 0
    count_lock = threading.Lock()

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        with count_lock:
            fetch_count += 1
            current = fetch_count
        if current == 1:
            return httpx.Response(200, json={"keys": [jwk1]})
        refresh_started.set()
        assert allow_refresh_finish.wait(timeout=5.0)
        return httpx.Response(200, json={"keys": [jwk1, jwk2]})

    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        ttl_seconds=300,
        min_refresh_interval_seconds=0,
        timeout_seconds=5.0,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert cache.get_key("k1") is not None
    assert fetch_count == 1

    def trigger_refresh():
        return cache.get_key("k2")

    with ThreadPoolExecutor(max_workers=2) as pool:
        future_refresh = pool.submit(trigger_refresh)
        assert refresh_started.wait(timeout=3.0)

        # Cached key k1 MUST return immediately while k2 refresh is blocked on the network.
        t0 = time.monotonic()
        cached_key = cache.get_key("k1")
        elapsed = time.monotonic() - t0
        assert cached_key is not None
        assert elapsed < 0.25

        allow_refresh_finish.set()
        assert future_refresh.result(timeout=3.0) is not None
        assert fetch_count == 2


def test_jwks_concurrent_unknown_kid_requests_coalesce_to_single_fetch() -> None:
    jwk1 = _rsa_jwk("k1")
    jwk2 = _rsa_jwk("k2")
    fetch_started = threading.Event()
    release_fetch = threading.Event()
    fetch_count = 0
    count_lock = threading.Lock()

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        with count_lock:
            fetch_count += 1
            current = fetch_count
        if current == 1:
            return httpx.Response(200, json={"keys": [jwk1]})
        fetch_started.set()
        assert release_fetch.wait(timeout=5.0)
        return httpx.Response(200, json={"keys": [jwk1, jwk2]})

    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        ttl_seconds=300,
        min_refresh_interval_seconds=0,
        timeout_seconds=5.0,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    assert cache.get_key("k1") is not None

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(cache.get_key, "k2") for _ in range(8)]
        assert fetch_started.wait(timeout=3.0)
        # Allow all waiters to arrive before releasing the single in-flight fetch.
        time.sleep(0.1)
        release_fetch.set()
        results = [f.result(timeout=5.0) for f in futures]

    assert all(r is not None for r in results)
    assert fetch_count == 2


def test_jwks_refresh_failure_preserves_valid_cached_keys_and_records_post_fetch_timestamp() -> (
    None
):
    jwk1 = _rsa_jwk("k1")
    fetch_count = 0
    call_start_times: list[float] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        fetch_count += 1
        call_start_times.append(time.monotonic())
        if fetch_count == 1:
            time.sleep(0.15)
            return httpx.Response(200, json={"keys": [jwk1]})
        time.sleep(0.15)
        return httpx.Response(500, text="idp error")

    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        ttl_seconds=300,
        min_refresh_interval_seconds=30,
        timeout_seconds=5.0,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )

    before_first = time.monotonic()
    assert cache.get_key("k1") is not None
    after_first = time.monotonic()
    # Fetched/attempt timestamps MUST reflect completion time, not pre-fetch time.
    assert cache._fetched_at >= before_first + 0.14
    assert cache._fetched_at <= after_first
    assert cache._last_refresh_attempt == cache._fetched_at

    # Move past cooldown and trigger failing unknown-kid refresh.
    cache._last_refresh_attempt = time.monotonic() - 31.0
    before_second = time.monotonic()
    assert cache.get_key("unknown-kid") is None
    assert fetch_count == 2
    assert cache._last_refresh_attempt >= before_second + 0.14
    # Valid cached key k1 MUST remain available.
    assert cache.get_key("k1") is not None
    assert fetch_count == 2


def test_jwks_oversized_response_rejected_both_header_and_streamed_chunk() -> None:
    # 1. Content-Length exceeding 128 KiB rejected immediately.
    def header_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-length": str(MAX_JWKS_RESPONSE_BYTES + 1)},
            content=b"{}",
        )

    cache_hdr = JWKSCache(
        jwks_url=_JWKS_URL,
        http_client=httpx.Client(transport=httpx.MockTransport(header_handler)),
    )
    assert cache_hdr.get_key("k1") is None

    # 2. Chunked / streaming response without Content-Length exceeding 128 KiB rejected.
    class _OversizedStream(httpx.SyncByteStream):
        def __iter__(self):
            chunk = b" " * 16_384
            for _ in range(10):  # 160 KiB > 128 KiB
                yield chunk

    def stream_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=_OversizedStream())

    cache_stream = JWKSCache(
        jwks_url=_JWKS_URL,
        http_client=httpx.Client(transport=httpx.MockTransport(stream_handler)),
    )
    assert cache_stream.get_key("k1") is None


def test_jwks_unknown_kid_never_authenticates_even_when_cache_populated() -> None:
    jwk1 = _rsa_jwk("k1")
    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        min_refresh_interval_seconds=30,
        http_client=httpx.Client(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"keys": [jwk1]}))
        ),
    )
    assert cache.get_key("k1") is not None
    assert cache.get_key("forged-kid") is None
    assert cache.get_key("k1") is not None


@pytest.mark.parametrize("bad_body", [b"not-json", b'{"keys": "bad"}', b'{"keys": []}'])
def test_jwks_malformed_or_empty_payloads_fail_closed(bad_body: bytes) -> None:
    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        http_client=httpx.Client(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=bad_body))
        ),
    )
    assert cache.get_key("k1") is None
