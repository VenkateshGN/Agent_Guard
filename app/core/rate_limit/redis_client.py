"""Bounded Redis 7 connection pool factory (supports redis:// and TLS rediss://)."""

from __future__ import annotations

import contextlib
import hashlib
import threading

import redis

from app.core.config import Settings

_CacheKey = tuple[str, str, int, float, float]

_client_lock = threading.Lock()
_cached_key: _CacheKey | None = None
_cached_client: redis.Redis | None = None


def _redis_cache_key(settings: Settings) -> _CacheKey:
    """Build a connection-identity cache key without retaining plaintext passwords."""
    if settings.redis_password is not None:
        raw_password = settings.redis_password.get_secret_value()
        password_fingerprint = "set:" + hashlib.sha256(raw_password.encode("utf-8")).hexdigest()
    else:
        password_fingerprint = "none"
    return (
        settings.redis_url.get_secret_value(),
        password_fingerprint,
        settings.redis_max_connections,
        settings.redis_connect_timeout_seconds,
        settings.redis_socket_timeout_seconds,
    )


def build_redis_client(settings: Settings) -> redis.Redis:
    """Create a bounded Redis client with explicit connect/socket timeouts."""
    password = (
        settings.redis_password.get_secret_value() if settings.redis_password is not None else None
    )
    kwargs: dict[str, object] = {
        "max_connections": settings.redis_max_connections,
        "socket_connect_timeout": settings.redis_connect_timeout_seconds,
        "socket_timeout": settings.redis_socket_timeout_seconds,
        "retry_on_timeout": False,
        "decode_responses": False,
        "health_check_interval": 30,
    }
    if password is not None:
        kwargs["password"] = password
    return redis.Redis.from_url(settings.redis_url.get_secret_value(), **kwargs)


def get_redis_client(settings: Settings) -> redis.Redis:
    """Return a pooled Redis client, recreating safely when any connection setting changes."""
    global _cached_key, _cached_client
    cache_key = _redis_cache_key(settings)
    with _client_lock:
        if _cached_client is None or _cached_key != cache_key:
            new_client = build_redis_client(settings)
            old_client = _cached_client
            _cached_client = new_client
            _cached_key = cache_key
            if old_client is not None:
                with contextlib.suppress(Exception):
                    old_client.close()
        return _cached_client


def reset_redis_client() -> None:
    """Close and clear the cached Redis pool (for clean shutdown and test isolation)."""
    global _cached_key, _cached_client
    with _client_lock:
        if _cached_client is not None:
            with contextlib.suppress(Exception):
                _cached_client.close()
            _cached_client = None
            _cached_key = None
