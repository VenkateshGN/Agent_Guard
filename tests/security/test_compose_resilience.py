"""Regression tests for PH-04/05/06 production Compose resilience and Nginx health."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PROD_COMPOSE = _REPO_ROOT / "docker-compose.prod.yml"
_DEV_COMPOSE = _REPO_ROOT / "docker-compose.yml"
_NGINX_CONF = _REPO_ROOT / "deploy" / "nginx" / "agentguard.conf"
_DOCKERFILE_API = _REPO_ROOT / "Dockerfile.api"


def _base_prod_env(**overrides: str) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "POSTGRES_USER": "ci_placeholder_user",
            "POSTGRES_PASSWORD": "ci_placeholder_password_not_real",
            "POSTGRES_DB": "agentguard",
            "REDIS_PASSWORD": "ci_placeholder_redis_password_not_real",
            "REDIS_ACL_FILE": "/tmp/ci-placeholder-redis.acl",
            "REDIS_PASSWORD_FILE": "/tmp/ci-placeholder-redis.pass",
            "DATABASE_URL": (
                "postgresql+psycopg://ci_placeholder_user:"
                "ci_placeholder_password_not_real@postgres:5432/agentguard"
            ),
            "API_KEY_PEPPER": "ci-placeholder-pepper-not-real-minimum-32-chars",
            "REDIS_URL": "redis://:ci_placeholder_redis_password_not_real@redis:6379/0",
            "OIDC_ISSUER": "https://idp.example.com",
            "OIDC_AUDIENCE": "https://api.example.com",
            "OIDC_JWKS_URL": "https://idp.example.com/.well-known/jwks.json",
            "METRICS_AUTH_TOKEN": "ci-placeholder-metrics-token-not-real-32chars",
            "TLS_CERT_DIR": "/tmp/certs",
        }
    )
    env.update(overrides)
    return env


def _render_prod_compose(**overrides: str) -> dict:
    result = subprocess.run(
        ["docker", "compose", "-f", str(_PROD_COMPOSE), "config", "--format", "json"],
        env=_base_prod_env(**overrides),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_stop_grace_periods_defaults_and_overrides() -> None:
    cfg = _render_prod_compose()
    assert cfg["services"]["worker"]["stop_grace_period"] == "45s"
    assert cfg["services"]["api"]["stop_grace_period"] == "20s"

    custom = _render_prod_compose(
        WORKER_STOP_GRACE_PERIOD="90s",
        API_STOP_GRACE_PERIOD="30s",
    )
    assert custom["services"]["worker"]["stop_grace_period"] in {"90s", "1m30s"}
    assert custom["services"]["api"]["stop_grace_period"] == "30s"


@pytest.mark.parametrize(
    ("service", "expected_mem_bytes", "expected_cpus"),
    [
        ("postgres", 1024**3, 1.0),
        ("redis", 256 * 1024**2, 0.5),
        ("api", 512 * 1024**2, 1.0),
        ("worker", 512 * 1024**2, 1.0),
        ("nginx", 128 * 1024**2, 0.5),
    ],
)
def test_all_services_have_resource_limits_and_log_rotation(
    service: str,
    expected_mem_bytes: int,
    expected_cpus: float,
) -> None:
    cfg = _render_prod_compose()
    svc = cfg["services"][service]

    assert int(svc["mem_limit"]) == expected_mem_bytes
    assert float(svc["cpus"]) == pytest.approx(expected_cpus)

    logging_cfg = svc["logging"]
    assert logging_cfg["driver"] == "json-file"
    assert logging_cfg["options"]["max-size"] == "10m"
    assert str(logging_cfg["options"]["max-file"]) == "5"


def test_resource_and_log_limits_are_env_overridable() -> None:
    cfg = _render_prod_compose(
        API_MEM_LIMIT="768m",
        API_CPUS="2.0",
        LOG_MAX_SIZE="25m",
        LOG_MAX_FILE="3",
    )
    api = cfg["services"]["api"]
    assert int(api["mem_limit"]) == 768 * 1024**2
    assert float(api["cpus"]) == pytest.approx(2.0)
    assert api["logging"]["options"]["max-size"] == "25m"
    assert str(api["logging"]["options"]["max-file"]) == "3"


def test_nginx_depends_on_api_healthy_and_uses_loopback_healthcheck() -> None:
    cfg = _render_prod_compose()
    nginx = cfg["services"]["nginx"]

    # Startup dependency waits for API health without introducing a cycle.
    assert nginx["depends_on"]["api"]["condition"] == "service_healthy"

    # Healthcheck probes loopback-only /nginx-health endpoint.
    hc_cmd = " ".join(nginx["healthcheck"]["test"])
    assert "http://127.0.0.1:8080/nginx-health" in hc_cmd

    # Port 8080 is never published externally.
    published_ports = {int(p["published"]) for p in nginx.get("ports", [])}
    assert published_ports == {80, 443}
    assert 8080 not in published_ports

    # Nginx config binds /nginx-health strictly to 127.0.0.1:8080.
    nginx_conf = _NGINX_CONF.read_text(encoding="utf-8")
    assert re.search(r"listen\s+127\.0\.0\.1:8080\s*;", nginx_conf) is not None
    assert not re.search(r"listen\s+(?:\[::\]:|0\.0\.0\.0:)?8080\s*;", nginx_conf)
    assert "location = /nginx-health" in nginx_conf

    # API Dockerfile keeps /health liveness semantics (never replaced with /ready).
    dockerfile_api = _DOCKERFILE_API.read_text(encoding="utf-8")
    assert "http://127.0.0.1:8000/health" in dockerfile_api
    assert "/ready" not in dockerfile_api


def test_dev_compose_remains_valid() -> None:
    result = subprocess.run(
        ["docker", "compose", "-f", str(_DEV_COMPOSE), "config", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_runtime_hardening_and_phase3_hygiene() -> None:
    import yaml

    cfg = _render_prod_compose()
    for svc_name in ("postgres", "redis", "api", "worker", "nginx"):
        sec_opts = cfg["services"][svc_name].get("security_opt", [])
        assert "no-new-privileges:true" in sec_opts

    for svc_name in ("api", "worker", "nginx"):
        svc = cfg["services"][svc_name]
        assert "ALL" in svc.get("cap_drop", [])
        assert svc.get("read_only") is True

    # PH-12/13: safe optional env vars wired without empty secret strings.
    api_env = cfg["services"]["api"]["environment"]
    assert api_env["OTEL_ALLOW_INSECURE_HTTP"] == "false"
    assert api_env["RATE_LIMIT_DEFAULT_SUBMIT_FAIL_MODE"] == "open"
    assert "RATE_LIMIT_KEY_SECRET" not in api_env

    # PH-14: modern http2 directive in Nginx (no deprecated listen ... http2).
    nginx_conf = _NGINX_CONF.read_text(encoding="utf-8")
    assert re.search(r"^\s*http2\s+on\s*;", nginx_conf, re.MULTILINE) is not None
    assert "listen 443 ssl http2;" not in nginx_conf

    # PH-17: worker image omits unused alembic files.
    dockerfile_worker = (_REPO_ROOT / "Dockerfile.worker").read_text(encoding="utf-8")
    assert "alembic" not in dockerfile_worker

    # PH-18: dev worker builds Dockerfile.worker (no floating uv image tag).
    dev_cfg = yaml.safe_load(_DEV_COMPOSE.read_text(encoding="utf-8"))
    dev_worker = dev_cfg["services"]["worker"]
    assert dev_worker["build"]["dockerfile"] == "Dockerfile.worker"
    assert "image" not in dev_worker


def test_database_config_env_forwarding_defaults_and_overrides() -> None:
    expected_defaults = {
        "DATABASE_POOL_SIZE": "5",
        "DATABASE_MAX_OVERFLOW": "10",
        "DATABASE_POOL_TIMEOUT": "30",
        "DATABASE_POOL_RECYCLE_SECONDS": "1800",
        "DATABASE_CONNECT_TIMEOUT_SECONDS": "5",
        "DATABASE_STATEMENT_TIMEOUT_MS": "15000",
        "DATABASE_LOCK_TIMEOUT_MS": "5000",
        "DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS": "30000",
    }
    default_cfg = _render_prod_compose()
    for svc_name in ("api", "worker"):
        svc_env = default_cfg["services"][svc_name]["environment"]
        for key, value in expected_defaults.items():
            assert svc_env[key] == value, f"{svc_name}.{key} default mismatch"

    overrides = {
        "DATABASE_POOL_SIZE": "12",
        "DATABASE_MAX_OVERFLOW": "20",
        "DATABASE_POOL_TIMEOUT": "45",
        "DATABASE_POOL_RECYCLE_SECONDS": "900",
        "DATABASE_CONNECT_TIMEOUT_SECONDS": "8",
        "DATABASE_STATEMENT_TIMEOUT_MS": "25000",
        "DATABASE_LOCK_TIMEOUT_MS": "7000",
        "DATABASE_IDLE_IN_TRANSACTION_TIMEOUT_MS": "60000",
    }
    override_cfg = _render_prod_compose(**overrides)
    for svc_name in ("api", "worker"):
        svc_env = override_cfg["services"][svc_name]["environment"]
        for key, value in overrides.items():
            assert svc_env[key] == value, f"{svc_name}.{key} override mismatch"
