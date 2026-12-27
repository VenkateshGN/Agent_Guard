"""Structural outbound URL validation shared by Settings, OIDC, OTLP, and Stripe adapters.

Defends against misconfiguration SSRF, embedded credentials, malformed base URLs,
control-character injection, and cloud metadata / unspecified IP targets without
breaking legitimate private-network IdPs or internal telemetry collectors.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_AWS_IPV6_METADATA = ipaddress.IPv6Address("fd00:ec2::254")


def _validate_ip_literal(host: str, *, name: str) -> None:
    """Reject cloud metadata, link-local, unspecified, multicast, and reserved IP literals."""
    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError:
        return

    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [parsed_ip]
    if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
        candidates.append(parsed_ip.ipv4_mapped)

    for ip in candidates:
        if ip.is_unspecified:
            raise ValueError(f"{name} must not target an unspecified IP address.")
        if ip.is_link_local or ip == _AWS_IPV6_METADATA:
            raise ValueError(f"{name} must not target a link-local or metadata IP address.")
        if ip.is_multicast:
            raise ValueError(f"{name} must not target a multicast IP address.")
        if ip.is_reserved and not ip.is_private and not ip.is_loopback:
            raise ValueError(f"{name} must not target a reserved IP address.")


def validate_outbound_url(
    raw_url: str,
    *,
    name: str,
    allow_http: bool = False,
    allow_query: bool = False,
    strip_trailing_slash: bool = False,
) -> str:
    """Parse and validate an operator-configured outbound HTTP(S) URL structurally.

    Enforces:
    - Non-blank string free of control characters or embedded whitespace.
    - Explicit ``https`` scheme (or ``http`` only when ``allow_http=True``).
    - Non-empty hostname and valid port (if present).
    - No embedded username/password credentials.
    - No fragments (``#...``) and no query strings (unless ``allow_query=True``).
    - No cloud metadata hostnames or link-local/unspecified/multicast/reserved IP literals.
    """
    if not isinstance(raw_url, str):
        raise ValueError(f"{name} must be a valid URL string.")
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError(f"{name} must not be blank.")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"{name} must not contain whitespace or control characters.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if scheme not in allowed_schemes:
        expected = "https:// or http://" if allow_http else "https://"
        raise ValueError(f"{name} must use {expected}.")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"{name} contains an invalid port.") from exc

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"{name} must not contain embedded credentials.")

    if parsed.fragment or "#" in cleaned:
        raise ValueError(f"{name} must not contain a URL fragment.")

    if not allow_query and (parsed.query or "?" in cleaned):
        raise ValueError(f"{name} must not contain a query string.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"{name} must include a valid hostname.")

    normalized_host = hostname.lower().rstrip(".")
    if not normalized_host:
        raise ValueError(f"{name} must include a valid hostname.")

    if normalized_host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"{name} must not target a cloud metadata hostname.")

    _validate_ip_literal(normalized_host, name=name)

    return cleaned.rstrip("/") if strip_trailing_slash else cleaned
