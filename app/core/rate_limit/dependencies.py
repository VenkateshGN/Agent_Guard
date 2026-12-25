"""FastAPI integration helpers for distributed rate limiting."""

from __future__ import annotations

import ipaddress

from fastapi import Request, Response

from app.core.config import get_settings
from app.core.rate_limit.limiter import get_rate_limiter
from app.core.rate_limit.policies import RateLimitScope

MAX_CLIENT_HOST_LENGTH = 128


def _is_trusted_proxy(host: str, trusted_cidrs: list[str]) -> bool:
    if not trusted_cidrs:
        return False
    try:
        peer_ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    for cidr in trusted_cidrs:
        try:
            if peer_ip in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def client_ip_identifier(request: Request) -> str:
    """Extract a bounded client identifier; trust X-Forwarded-For ONLY from trusted proxies."""
    client = getattr(request, "client", None)
    raw_host = client.host if client is not None and client.host else "unknown"
    peer_host = str(raw_host)[:MAX_CLIENT_HOST_LENGTH]

    trusted_cidrs = get_settings().trusted_proxy_cidrs
    if _is_trusted_proxy(peer_host, trusted_cidrs):
        forwarded = request.headers.getlist("x-forwarded-for")
        if len(forwarded) == 1 and forwarded[0].strip():
            # Trusted proxy appends/rewrites the verified client IP at the leftmost position.
            candidate = forwarded[0].split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return f"ip:{candidate[:MAX_CLIENT_HOST_LENGTH]}"
            except ValueError:
                pass
    return f"ip:{peer_host}"


def enforce_rate_limit(
    *,
    scope: RateLimitScope,
    identity: str,
    response: Response | None = None,
) -> None:
    """Enforce a distributed rate limit and attach standard X-RateLimit-* headers."""
    decision = get_rate_limiter().enforce(scope=scope, identity=identity)
    if response is not None:
        for header_name, header_val in decision.to_headers().items():
            response.headers[header_name] = header_val


def check_auth_failure_limit(
    *,
    scope: RateLimitScope,
    request: Request,
) -> None:
    """Record and enforce failed authentication abuse limits scoped to client IP."""
    get_rate_limiter().enforce(scope=scope, identity=client_ip_identifier(request))
