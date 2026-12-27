"""Regression tests for Option B single authoritative proxy parser (PH-02/PH-03).

Uvicorn runs with ``--no-proxy-headers`` so ``scope["client"]`` always remains the real
TCP peer address and ``scope["scheme"]`` is never rewritten from ``X-Forwarded-Proto``.
AgentGuard's ``client_ip_identifier()`` is the single authoritative ``X-Forwarded-For`` parser.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from pathlib import Path
from unittest.mock import patch

import pytest
import uvicorn.config
import yaml
from pydantic import SecretStr, ValidationError
from starlette.requests import Request
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.core.config import Settings
from app.core.rate_limit.dependencies import client_ip_identifier

_REPO_ROOT = Path(__file__).resolve().parents[2]
_NGINX_EDGE_IP = "172.28.0.10"
_NGINX_EDGE_CIDR = f"{_NGINX_EDGE_IP}/32"


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "app_env": "test",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _run_uvicorn_loaded_asgi(
    *,
    peer_host: str,
    headers: list[tuple[str, str]],
    trusted_proxy_cidrs: list[str],
    initial_scheme: str = "http",
) -> dict[str, str | bool]:
    """Run an ASGI app loaded via Uvicorn Config(proxy_headers=False) and inspect scope + IP."""
    observed: dict[str, str | bool] = {}

    async def inner_app(scope, _receive, _send) -> None:
        request = Request(scope)
        observed["raw_client_host"] = request.client.host if request.client is not None else ""
        observed["scheme"] = scope["scheme"]
        with patch(
            "app.core.rate_limit.dependencies.get_settings",
            return_value=_settings(trusted_proxy_cidrs=trusted_proxy_cidrs),
        ):
            observed["client_ip"] = client_ip_identifier(request)

    cfg = uvicorn.config.Config(inner_app, proxy_headers=False)
    cfg.load()
    observed["proxy_headers_middleware_installed"] = isinstance(
        cfg.loaded_app, ProxyHeadersMiddleware
    )

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health",
        "scheme": initial_scheme,
        "client": (peer_host, 54321),
        "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers],
    }

    async def _noop_receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _noop_send(_message) -> None:
        return None

    asyncio.run(cfg.loaded_app(scope, _noop_receive, _noop_send))
    return observed


@pytest.mark.parametrize("bad_cidr", ["*", "0.0.0.0/0", "::/0", "not-a-cidr"])
def test_settings_reject_wildcard_and_invalid_trusted_proxy_cidrs(bad_cidr: str) -> None:
    with pytest.raises(ValidationError):
        _settings(trusted_proxy_cidrs=[bad_cidr])


@pytest.mark.parametrize("valid_cidr", [_NGINX_EDGE_CIDR, "172.28.0.0/24", "10.0.0.0/8", "::1/128"])
def test_settings_accept_explicit_non_wildcard_trusted_proxy_cidrs(valid_cidr: str) -> None:
    cfg = _settings(trusted_proxy_cidrs=[valid_cidr])
    assert cfg.trusted_proxy_cidrs == [valid_cidr]


def test_trusted_nginx_peer_preserved_and_scheme_not_rewritten() -> None:
    res = _run_uvicorn_loaded_asgi(
        peer_host=_NGINX_EDGE_IP,
        headers=[
            ("X-Forwarded-For", "203.0.113.10"),
            ("X-Forwarded-Proto", "https"),
        ],
        trusted_proxy_cidrs=[_NGINX_EDGE_CIDR],
    )
    assert res["proxy_headers_middleware_installed"] is False
    # Uvicorn does NOT rewrite scope["client"] or scope["scheme"].
    assert res["raw_client_host"] == _NGINX_EDGE_IP
    assert res["scheme"] == "http"
    # AgentGuard's parser receives the real Nginx peer and extracts the client IP.
    assert res["client_ip"] == "ip:203.0.113.10"


@pytest.mark.parametrize("untrusted_peer", ["198.51.100.7", "172.28.0.99", "172.29.0.5"])
def test_untrusted_direct_peer_cannot_spoof_ip_or_scheme(untrusted_peer: str) -> None:
    res = _run_uvicorn_loaded_asgi(
        peer_host=untrusted_peer,
        headers=[
            ("X-Forwarded-For", "203.0.113.9"),
            ("X-Forwarded-Proto", "https"),
        ],
        trusted_proxy_cidrs=[_NGINX_EDGE_CIDR],
    )
    assert res["proxy_headers_middleware_installed"] is False
    assert res["raw_client_host"] == untrusted_peer
    assert res["scheme"] == "http"
    assert res["client_ip"] == f"ip:{untrusted_peer}"


def test_multi_hop_xff_parsed_by_agentguard_not_uvicorn() -> None:
    res = _run_uvicorn_loaded_asgi(
        peer_host=_NGINX_EDGE_IP,
        headers=[
            ("X-Forwarded-For", "1.2.3.4"),
            ("X-Forwarded-For", f"203.0.113.25, {_NGINX_EDGE_IP}"),
            ("X-Forwarded-Proto", "https"),
        ],
        trusted_proxy_cidrs=[_NGINX_EDGE_CIDR],
    )
    assert res["proxy_headers_middleware_installed"] is False
    assert res["raw_client_host"] == _NGINX_EDGE_IP
    assert res["scheme"] == "http"
    assert res["client_ip"] == "ip:203.0.113.25"


def test_malformed_xff_triggers_agentguard_fail_safe() -> None:
    """Prove AgentGuard's parser (not Uvicorn) executes and fails safe on malformed hops."""
    res = _run_uvicorn_loaded_asgi(
        peer_host=_NGINX_EDGE_IP,
        headers=[("X-Forwarded-For", "1.2.3.4, not-an-ip")],
        trusted_proxy_cidrs=[_NGINX_EDGE_CIDR],
    )
    assert res["proxy_headers_middleware_installed"] is False
    assert res["raw_client_host"] == _NGINX_EDGE_IP
    # Would have been "ip:not-an-ip" if Uvicorn ProxyHeadersMiddleware were enabled.
    assert res["client_ip"] == f"ip:{_NGINX_EDGE_IP}"


def test_ipv4_mapped_ipv6_peer_and_forwarded_ip_normalized() -> None:
    trusted = _run_uvicorn_loaded_asgi(
        peer_host=f"::ffff:{_NGINX_EDGE_IP}",
        headers=[("X-Forwarded-For", "::ffff:203.0.113.10")],
        trusted_proxy_cidrs=[_NGINX_EDGE_CIDR],
    )
    assert trusted["proxy_headers_middleware_installed"] is False
    assert trusted["raw_client_host"] == f"::ffff:{_NGINX_EDGE_IP}"
    assert trusted["client_ip"] == "ip:203.0.113.10"

    untrusted = _run_uvicorn_loaded_asgi(
        peer_host="::ffff:198.51.100.7",
        headers=[("X-Forwarded-For", "203.0.113.99")],
        trusted_proxy_cidrs=[_NGINX_EDGE_CIDR],
    )
    assert untrusted["client_ip"] == "ip:198.51.100.7"


def test_dockerfile_prod_compose_and_nginx_enforce_option_b_boundary() -> None:
    dockerfile_api = (_REPO_ROOT / "Dockerfile.api").read_text(encoding="utf-8")
    compose = yaml.safe_load((_REPO_ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8"))
    nginx_conf = (_REPO_ROOT / "deploy" / "nginx" / "agentguard.conf").read_text(encoding="utf-8")

    # Dockerfile.api disables Uvicorn proxy headers explicitly and removes FORWARDED_ALLOW_IPS.
    cmd_lines = [line.strip() for line in dockerfile_api.splitlines() if line.startswith("CMD ")]
    assert len(cmd_lines) == 1
    cmd_args = json.loads(cmd_lines[0].removeprefix("CMD ").strip())
    assert "--no-proxy-headers" in cmd_args
    assert "--proxy-headers" not in cmd_args
    assert "--forwarded-allow-ips" not in cmd_args
    assert "FORWARDED_ALLOW_IPS" not in dockerfile_api

    # edge network has deterministic IPAM subnet containing Nginx's static IP.
    edge_subnets = compose["networks"]["edge"]["ipam"]["config"]
    assert len(edge_subnets) == 1
    assert "172.28.0.0/24" in str(edge_subnets[0]["subnet"])
    assert ipaddress.ip_address(_NGINX_EDGE_IP) in ipaddress.ip_network("172.28.0.0/24")

    nginx_edge_cfg = compose["services"]["nginx"]["networks"]["edge"]
    assert _NGINX_EDGE_IP in str(nginx_edge_cfg["ipv4_address"])

    # API keeps port 8000 unpublished, drops FORWARDED_ALLOW_IPS, pins TRUSTED_PROXY_CIDRS to /32.
    api_service = compose["services"]["api"]
    assert "ports" not in api_service
    api_env = api_service["environment"]
    assert "FORWARDED_ALLOW_IPS" not in api_env
    trusted_expr = str(api_env["TRUSTED_PROXY_CIDRS"])
    assert _NGINX_EDGE_IP in trusted_expr and "/32" in trusted_expr
    assert "*" not in trusted_expr
    assert json.loads(f'["{_NGINX_EDGE_IP}/32"]') == [_NGINX_EDGE_CIDR]

    # Data/worker services remain isolated on internal: true with no published ports.
    assert compose["networks"]["internal"]["internal"] is True
    for internal_svc in ("postgres", "redis", "worker"):
        assert compose["services"][internal_svc]["networks"] == ["internal"]
        assert "ports" not in compose["services"][internal_svc]

    # Nginx overwrites X-Forwarded-For with $remote_addr (never appends client-supplied header).
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in nginx_conf
    assert "$proxy_add_x_forwarded_for" not in nginx_conf
