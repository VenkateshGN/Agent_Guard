"""Security regression tests for PH-01 Redis credential hardening."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PROD_COMPOSE = _REPO_ROOT / "docker-compose.prod.yml"
_DEV_COMPOSE = _REPO_ROOT / "docker-compose.yml"
_CI_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _base_prod_env() -> dict[str, str]:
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
    return env


def test_no_requirepass_or_redis_cli_dash_a_in_either_compose_file() -> None:
    for path in (_PROD_COMPOSE, _DEV_COMPOSE):
        content = path.read_text(encoding="utf-8")
        assert "--requirepass" not in content
        assert "redis-cli -a" not in content


def test_prod_compose_redis_uses_file_backed_acl_secrets_without_env_password() -> None:
    prod = yaml.safe_load(_PROD_COMPOSE.read_text(encoding="utf-8"))
    redis_svc = prod["services"]["redis"]

    # Production Redis has no REDIS_PASSWORD env var.
    assert "environment" not in redis_svc or "REDIS_PASSWORD" not in redis_svc["environment"]

    # Mounts both required external secrets.
    assert set(redis_svc["secrets"]) == {"redis_acl", "redis_password"}
    assert "REDIS_ACL_FILE" in str(prod["secrets"]["redis_acl"]["file"])
    assert "REDIS_PASSWORD_FILE" in str(prod["secrets"]["redis_password"]["file"])

    # Uses direct redis-server exec with --aclfile and AOF enabled (allows privilege drop).
    assert redis_svc["command"] == [
        "redis-server",
        "--appendonly",
        "yes",
        "--aclfile",
        "/run/secrets/redis_acl",
    ]

    # Healthcheck reads mounted password file via REDISCLI_AUTH (no -a flag).
    hc_cmd = " ".join(redis_svc["healthcheck"]["test"])
    assert "REDISCLI_AUTH=" in hc_cmd
    assert "/run/secrets/redis_password" in hc_cmd
    assert "redis-cli ping" in hc_cmd

    # API retains existing env-based REDIS_URL / REDIS_PASSWORD configuration.
    api_env = prod["services"]["api"]["environment"]
    assert "REDIS_URL" in api_env
    assert "REDIS_PASSWORD" in api_env

    # Worker does not reference Redis.
    worker_env = prod["services"]["worker"]["environment"]
    assert "REDIS_URL" not in worker_env
    assert "REDIS_PASSWORD" not in worker_env


def test_dev_compose_redis_preserves_passwordless_and_uses_tmp_sha256_acl() -> None:
    dev = yaml.safe_load(_DEV_COMPOSE.read_text(encoding="utf-8"))
    redis_svc = dev["services"]["redis"]
    cmd_script = "\n".join(redis_svc["command"])

    # Preserves passwordless mode when REDIS_PASSWORD is unset/empty and drops to redis user.
    assert 'if [ -n "$$REDIS_PASSWORD" ]; then' in cmd_script
    assert "exec /usr/local/bin/docker-entrypoint.sh redis-server --appendonly yes\n" in cmd_script

    # Uses umask 077, chown redis:redis, SHA-256 ACL in /tmp (never /data), and official entrypoint.
    assert "umask 077" in cmd_script
    assert "sha256sum" in cmd_script
    assert "user default on #%s ~* &* +@all" in cmd_script
    assert "/tmp/redis.acl" in cmd_script
    assert "/data/redis.acl" not in cmd_script
    assert "chown redis:redis /tmp/redis.acl" in cmd_script
    assert (
        "exec /usr/local/bin/docker-entrypoint.sh redis-server "
        "--appendonly yes --aclfile /tmp/redis.acl"
    ) in cmd_script

    # Healthcheck uses REDISCLI_AUTH when password is set and plain ping otherwise.
    hc_script = "\n".join(redis_svc["healthcheck"]["test"])
    assert 'REDISCLI_AUTH="$$REDIS_PASSWORD" redis-cli ping' in hc_script
    assert "redis-cli ping" in hc_script


@pytest.mark.parametrize("missing_var", ["REDIS_ACL_FILE", "REDIS_PASSWORD_FILE"])
def test_prod_compose_fails_closed_when_secret_path_var_missing(missing_var: str) -> None:
    env = _base_prod_env()
    env.pop(missing_var, None)
    result = subprocess.run(
        ["docker", "compose", "-f", str(_PROD_COMPOSE), "config", "-q"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert missing_var in (result.stderr + result.stdout)


def test_prod_and_dev_compose_config_and_ci_placeholders_valid() -> None:
    prod_res = subprocess.run(
        ["docker", "compose", "-f", str(_PROD_COMPOSE), "config", "-q"],
        env=_base_prod_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert prod_res.returncode == 0, prod_res.stderr

    dev_res = subprocess.run(
        ["docker", "compose", "-f", str(_DEV_COMPOSE), "config", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert dev_res.returncode == 0, dev_res.stderr

    ci = yaml.safe_load(_CI_WORKFLOW.read_text(encoding="utf-8"))
    compose_step = next(
        step
        for step in ci["jobs"]["backend"]["steps"]
        if step.get("name") == "Validate production Docker Compose syntax"
    )
    assert "REDIS_ACL_FILE" in compose_step["env"]
    assert "REDIS_PASSWORD_FILE" in compose_step["env"]


def test_gitignore_excludes_acl_and_secrets_dir() -> None:
    gitignore = (_REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "*.acl" in gitignore
    assert "secrets/" in gitignore


def test_acl_hash_formula_matches_expected_redis_format() -> None:
    sample_pw = 'p@ss"with\\special #chars and spaces'
    expected_hash = hashlib.sha256(sample_pw.encode("utf-8")).hexdigest()
    acl_line = f"user default on #{expected_hash} ~* &* +@all"
    assert len(expected_hash) == 64
    assert sample_pw not in acl_line
    assert acl_line.startswith("user default on #")
    assert acl_line.endswith(" ~* &* +@all")
