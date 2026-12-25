"""Bounded Redis 7 connection pool factory (supports redis:// and TLS rediss://)."""

from __future__ import annotations

import contextlib
import threading

import redis

from app.core.config import Settings

_client_lock = threading.Lock()
_cached_url: str | None = None
_cached_client: redis.Redis | None = None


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
    return redis.Redis.from_url(settings.redis_url, **kwargs)


def get_redis_client(settings: Settings) -> redis.Redis:
    """Return a process-wide pooled Redis client, recreating cleanly if URL changes."""
    global _cached_url, _cached_client
    with _client_lock:
        if _cached_client is None or _cached_url != settings.redis_url:
            _cached_client = build_redis_client(settings)
            _cached_url = settings.redis_url
        return _cached_client


def reset_redis_client() -> None:
    """Close and clear the cached Redis pool (for clean shutdown and test isolation)."""
    global _cached_url, _cached_client
    with _client_lock:
        if _cached_client is not None:
            with contextlib.suppress(Exception):
                _cached_client.close()
            _cached_client = None
            _cached_url = None
