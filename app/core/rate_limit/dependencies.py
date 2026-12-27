"""FastAPI integration helpers for distributed rate limiting."""

from __future__ import annotations

import ipaddress

from fastapi import Request, Response

from app.core.config import get_settings
from app.core.rate_limit.limiter import get_rate_limiter
from app.core.rate_limit.policies import RateLimitScope

MAX_CLIENT_HOST_LENGTH = 128


def _parse_normalized_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IP string and unwrap IPv4-mapped IPv6 addresses to canonical IPv4 form."""
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def _is_trusted_proxy(
    peer: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
    trusted_cidrs: list[str],
) -> bool:
    if not trusted_cidrs:
        return False
    peer_ip = _parse_normalized_ip(peer) if isinstance(peer, str) else peer
    if peer_ip is None:
        return False
    for cidr in trusted_cidrs:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            if peer_ip in network:
                return True
        except ValueError:
            continue
    return False


def client_ip_identifier(request: Request) -> str:
    """Extract a bounded, canonical client IP walking X-Forwarded-For right-to-left.

    Only consulted when the direct socket peer matches ``trusted_proxy_cidrs``. Traversing from
    the rightmost (closest-to-app) hop toward the client prevents untrusted callers from spoofing
    the leftmost address when an upstream proxy appends to ``X-Forwarded-For``.
    """
    client = getattr(request, "client", None)
    raw_host = client.host if client is not None and client.host else "unknown"
    peer_host = str(raw_host)[:MAX_CLIENT_HOST_LENGTH]
    peer_ip = _parse_normalized_ip(peer_host)
    canonical_peer = str(peer_ip)[:MAX_CLIENT_HOST_LENGTH] if peer_ip is not None else peer_host

    trusted_cidrs = get_settings().trusted_proxy_cidrs
    if peer_ip is None or not _is_trusted_proxy(peer_ip, trusted_cidrs):
        return f"ip:{canonical_peer}"

    forwarded_headers = request.headers.getlist("x-forwarded-for")
    if not forwarded_headers:
        return f"ip:{canonical_peer}"

    hops: list[str] = []
    for header in forwarded_headers:
        for part in header.split(","):
            entry = part.strip()
            if entry:
                hops.append(entry)

    last_valid_ip: str | None = None
    for candidate in reversed(hops):
        parsed_candidate = _parse_normalized_ip(candidate)
        if parsed_candidate is None:
            # Fail safe at malformed entries — never trust addresses further left.
            return f"ip:{(last_valid_ip or canonical_peer)[:MAX_CLIENT_HOST_LENGTH]}"
        canonical_candidate = str(parsed_candidate)
        last_valid_ip = canonical_candidate
        if not _is_trusted_proxy(parsed_candidate, trusted_cidrs):
            return f"ip:{canonical_candidate[:MAX_CLIENT_HOST_LENGTH]}"

    return f"ip:{(last_valid_ip or canonical_peer)[:MAX_CLIENT_HOST_LENGTH]}"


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
