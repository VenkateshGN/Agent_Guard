"""Comprehensive security & RBAC tests for Week 7 Step 7B OIDC/JWT authentication.

Uses ephemeral in-memory RSA/EC test keypairs and synthetic tokens only — never real IdP secrets.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.oidc import JWKSCache, OIDCVerifier
from app.core.rbac import Permission, ReviewerRole, has_permission, parse_roles
from app.db.session import get_db
from app.main import create_app

_ISSUER = "https://idp.example.test/"
_AUDIENCE = "https://api.agentguard.example.test"
_JWKS_URL = "https://idp.example.test/.well-known/jwks.json"
_LEGACY_KEY = "rev_legacy_step7b_key_0123456789ABCDEFGH"
_AGENT_KEY = f"ag_dev_123456789.{'C' * 43}"


def _make_rsa_keypair(kid: str = "rsa-key-1") -> tuple[object, dict]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    return priv, jwk


def _make_ec_keypair(kid: str = "ec-key-1") -> tuple[object, dict]:
    priv = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(ECAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = kid
    jwk["use"] = "sig"
    return priv, jwk


def _make_settings(
    *,
    mode: str = "oidc",
    app_env: str = "test",
    legacy_key: str | None = _LEGACY_KEY,
    with_oidc: bool = True,
) -> Settings:
    return Settings(
        _env_file=None,
        app_env=app_env,  # type: ignore[arg-type]
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        reviewer_auth_mode=mode,  # type: ignore[arg-type]
        reviewer_api_key=SecretStr(legacy_key) if legacy_key else None,
        oidc_issuer=_ISSUER if with_oidc else None,
        oidc_audience=_AUDIENCE if with_oidc else None,
        oidc_jwks_url=_JWKS_URL if with_oidc else None,
    )


def _mock_jwks_cache(jwks: list[dict], *, min_refresh: int = 30) -> tuple[JWKSCache, list[int]]:
    hits = [0]

    def handler(_request: httpx.Request) -> httpx.Response:
        hits[0] += 1
        return httpx.Response(200, json={"keys": jwks})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cache = JWKSCache(
        jwks_url=_JWKS_URL,
        ttl_seconds=300,
        min_refresh_interval_seconds=min_refresh,
        http_client=client,
    )
    return cache, hits


def _sign(
    priv_key: object,
    *,
    kid: str = "rsa-key-1",
    alg: str = "RS256",
    sub: str | None = "user-alice",
    iss: str = _ISSUER,
    aud: str = _AUDIENCE,
    roles: object = ("reviewer",),
    exp_delta: timedelta = timedelta(minutes=15),
    include_roles: bool = True,
) -> str:
    now = datetime.now(UTC)
    claims: dict = {
        "iss": iss,
        "aud": aud,
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=5)).timestamp()),
        "exp": int((now + exp_delta).timestamp()),
    }
    if sub is not None:
        claims["sub"] = sub
    if include_roles:
        claims["roles"] = list(roles) if isinstance(roles, tuple) else roles
    return jwt.encode(claims, priv_key, algorithm=alg, headers={"kid": kid})


def test_rbac_role_permission_matrix_and_fail_closed_parsing() -> None:
    assert parse_roles(None) is None
    assert parse_roles([]) is None
    assert parse_roles(["unknown"]) is None
    assert parse_roles(["viewer", "bogus"]) is None
    assert parse_roles(123) is None
    assert parse_roles(["Reviewer"]) == frozenset({ReviewerRole.REVIEWER})
    assert parse_roles("admin") == frozenset({ReviewerRole.ADMIN})

    viewer = frozenset({ReviewerRole.VIEWER})
    reviewer = frozenset({ReviewerRole.REVIEWER})
    operator = frozenset({ReviewerRole.OPERATOR})
    admin = frozenset({ReviewerRole.ADMIN})

    assert has_permission(viewer, Permission.DASHBOARD_READ)
    assert has_permission(viewer, Permission.AUDIT_READ)
    assert not has_permission(viewer, Permission.APPROVAL_DECIDE)
    assert not has_permission(viewer, Permission.RECOVERY_EXECUTE)

    assert has_permission(reviewer, Permission.APPROVAL_DECIDE)
    assert has_permission(reviewer, Permission.RECOVERY_DECIDE)
    assert not has_permission(reviewer, Permission.RECOVERY_EXECUTE)
    assert not has_permission(reviewer, Permission.EXECUTION_OPERATE)
    assert not has_permission(reviewer, Permission.SECURITY_CONFIG_MANAGE)

    assert has_permission(operator, Permission.RECOVERY_EXECUTE)
    assert has_permission(operator, Permission.EXECUTION_OPERATE)
    assert not has_permission(operator, Permission.SECURITY_CONFIG_MANAGE)

    assert all(has_permission(admin, perm) for perm in Permission)


def test_oidc_config_validation_fails_closed() -> None:
    with pytest.raises(ValidationError):
        _make_settings(mode="bogus_mode")
    with pytest.raises(ValidationError):
        _make_settings(mode="oidc", with_oidc=False)
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="production",
            database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
            api_key_pepper=SecretStr("p" * 40),
            reviewer_auth_mode="oidc",
            oidc_issuer="http://insecure.example.com/",
            oidc_audience=_AUDIENCE,
            oidc_jwks_url="http://insecure.example.com/jwks",
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            app_env="test",
            database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
            api_key_pepper=SecretStr("p" * 40),
            reviewer_auth_mode="oidc",
            oidc_issuer=_ISSUER,
            oidc_audience=_AUDIENCE,
            oidc_jwks_url=_JWKS_URL,
            oidc_allowed_algorithms=("HS256",),
        )


def test_oidc_jwt_validation_rejects_bad_tokens_and_supports_rotation() -> None:
    priv1, jwk1 = _make_rsa_keypair("k1")
    priv2, jwk2 = _make_rsa_keypair("k2")
    ec_priv, ec_jwk = _make_ec_keypair("ec1")
    jwks_list: list[dict] = [jwk1, ec_jwk]
    cache, hits = _mock_jwks_cache(jwks_list, min_refresh=0)
    verifier = OIDCVerifier(settings=_make_settings(mode="oidc"), jwks_cache=cache)

    # Valid RS256 and ES256 tokens accepted.
    good_rs = _sign(priv1, kid="k1", sub="alice", roles=("reviewer",))
    principal = verifier.verify_token(good_rs)
    assert principal.subject == "alice"
    assert principal.roles == frozenset({ReviewerRole.REVIEWER})

    good_ec = _sign(ec_priv, kid="ec1", alg="ES256", sub="bob", roles=("operator",))
    assert verifier.verify_token(good_ec).subject == "bob"
    assert hits[0] == 1  # served from cache

    # Key rotation: add k2 and verify controlled refresh picks it up.
    jwks_list.append(jwk2)
    rotated = _sign(priv2, kid="k2", sub="carol", roles=("admin",))
    assert verifier.verify_token(rotated).subject == "carol"
    assert hits[0] == 2

    # Wrong signature (signed with priv1, claims kid k2).
    bad_sig = _sign(priv1, kid="k2")
    with pytest.raises(AuthenticationError):
        verifier.verify_token(bad_sig)

    # Expired token.
    expired = _sign(priv1, kid="k1", exp_delta=timedelta(minutes=-10))
    with pytest.raises(AuthenticationError):
        verifier.verify_token(expired)

    # Wrong issuer & audience.
    with pytest.raises(AuthenticationError):
        verifier.verify_token(_sign(priv1, kid="k1", iss="https://evil.example.test/"))
    with pytest.raises(AuthenticationError):
        verifier.verify_token(_sign(priv1, kid="k1", aud="https://other-api.example.test"))

    # Unsupported algorithms: HS256 & none.
    hs_tok = jwt.encode(
        {
            "sub": "alice",
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
            "roles": ["admin"],
        },
        "symmetric-secret-value-at-least-32-chars",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    with pytest.raises(AuthenticationError):
        verifier.verify_token(hs_tok)

    none_tok = jwt.encode({"sub": "alice", "roles": ["admin"]}, key="", algorithm="none")
    with pytest.raises(AuthenticationError):
        verifier.verify_token(none_tok)

    # Missing subject.
    with pytest.raises(AuthenticationError):
        verifier.verify_token(_sign(priv1, kid="k1", sub=None))

    # Missing or invalid role claim -> 403 INSUFFICIENT_ROLE.
    with pytest.raises(AuthorizationError):
        verifier.verify_token(_sign(priv1, kid="k1", include_roles=False))
    with pytest.raises(AuthorizationError):
        verifier.verify_token(_sign(priv1, kid="k1", roles=("superhacker",)))


def test_http_rbac_spoofing_isolation_and_mode_boundaries() -> None:
    priv, jwk = _make_rsa_keypair("k1")
    cache, _ = _mock_jwks_cache([jwk])
    oidc_settings = _make_settings(mode="oidc")
    verifier = OIDCVerifier(settings=oidc_settings, jwks_cache=cache)

    app = create_app()
    mock_db = MagicMock()
    app.dependency_overrides[get_db] = lambda: mock_db

    viewer_tok = _sign(priv, kid="k1", sub="viewer-1", roles=("viewer",))
    reviewer_tok = _sign(priv, kid="k1", sub="reviewer-1", roles=("reviewer",))
    operator_tok = _sign(priv, kid="k1", sub="operator-1", roles=("operator",))
    admin_tok = _sign(priv, kid="k1", sub="admin-1", roles=("admin",))
    expired_tok = _sign(
        priv, kid="k1", sub="admin-1", roles=("admin",), exp_delta=timedelta(minutes=-5)
    )

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=oidc_settings),
        patch("app.modules.approvals.dependencies.get_oidc_verifier", return_value=verifier),
        patch("app.modules.diagnosis.router.get_settings", return_value=oidc_settings),
        patch("app.modules.recovery.router.get_settings", return_value=oidc_settings),
        patch("app.modules.dashboard.router._dashboard_service") as mock_dash,
        patch("app.modules.approvals.router._approval_service") as mock_appr,
        patch("app.modules.recovery.router._recovery_service") as mock_rec,
        patch("app.modules.execution.router._stale_detector") as mock_sweep,
        TestClient(app) as client,
    ):
        mock_dash.get_overview.return_value = {
            "total_agents": 0,
            "active_agents": 0,
            "inactive_agents": 0,
            "total_actions": 0,
            "actions_awaiting_approval": 0,
            "actions_approved": 0,
            "actions_rejected": 0,
            "actions_executing": 0,
            "actions_escalated": 0,
            "successful_executions": 0,
            "failed_executions": 0,
            "unknown_executions": 0,
            "pending_recovery_decisions": 0,
        }
        mock_appr.approve.return_value = {
            "approval_id": str(uuid4()),
            "action_id": str(uuid4()),
            "approval_status": "APPROVED",
            "action_status": "APPROVED",
            "approver_id": "reviewer-1",
            "reason": None,
            "comment": None,
            "requested_at": datetime.now(UTC).isoformat(),
            "decided_at": datetime.now(UTC).isoformat(),
            "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
            "correlation_id": "corr_test_approve",
        }
        mock_rec.execute_decision.return_value = {
            "decision": {
                "id": str(uuid4()),
                "execution_id": str(uuid4()),
                "action_id": str(uuid4()),
                "recovery_action": "RECONCILE",
                "status": "EXECUTED",
                "reason": "ok",
                "created_at": datetime.now(UTC).isoformat(),
                "updated_at": datetime.now(UTC).isoformat(),
            },
            "execution_status": "SUCCEEDED",
            "action_status": "COMPLETED",
            "attempt_number": None,
            "reconciliation_outcome": "SUCCEEDED",
            "outcome_status": "EXECUTED",
        }
        mock_sweep.sweep_stale.return_value = {
            "marked_unknown_count": 0,
            "execution_ids": [],
        }

        # Viewer can read dashboard, CANNOT approve or execute.
        assert (
            client.get(
                "/api/v1/dashboard/overview",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code
            == 200
        )
        r_viewer_approve = client.post(
            f"/api/v1/approvals/{uuid4()}/approve",
            headers={"Authorization": f"Bearer {viewer_tok}"},
        )
        assert r_viewer_approve.status_code == 403
        assert r_viewer_approve.json()["error"]["code"] == "INSUFFICIENT_ROLE"

        # Reviewer can approve, AND X-Reviewer-ID spoofing is ignored (verified `sub` used!).
        r_rev_approve = client.post(
            f"/api/v1/approvals/{uuid4()}/approve",
            headers={
                "Authorization": f"Bearer {reviewer_tok}",
                "X-Reviewer-ID": "spoofed-admin",
            },
        )
        assert r_rev_approve.status_code == 200
        passed_reviewer = mock_appr.approve.call_args.kwargs["reviewer"]
        assert passed_reviewer.reviewer_id == "reviewer-1"
        assert passed_reviewer.auth_method == "oidc"

        # Reviewer CANNOT execute approved recovery or run operator sweep.
        assert (
            client.post(
                f"/api/v1/recovery-decisions/{uuid4()}/execute",
                headers={"Authorization": f"Bearer {reviewer_tok}"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/executions/sweep-stale",
                headers={"Authorization": f"Bearer {reviewer_tok}"},
            ).status_code
            == 403
        )

        # Operator and Admin CAN execute approved recovery and sweep.
        for tok in (operator_tok, admin_tok):
            assert (
                client.post(
                    f"/api/v1/recovery-decisions/{uuid4()}/execute",
                    headers={"Authorization": f"Bearer {tok}"},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    "/api/v1/executions/sweep-stale",
                    headers={"Authorization": f"Bearer {tok}"},
                ).status_code
                == 200
            )

        # Agent API key MUST be rejected on reviewer/dashboard endpoints.
        assert (
            client.get(
                "/api/v1/dashboard/overview",
                headers={"Authorization": f"Bearer {_AGENT_KEY}"},
            ).status_code
            == 401
        )

        # Reviewer JWT MUST be rejected on agent-only endpoint (/api/v1/agents/me).
        r_jwt_on_agent = client.get(
            "/api/v1/agents/me",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_jwt_on_agent.status_code == 401

        # Legacy shared key disabled in oidc mode.
        assert (
            client.get(
                "/api/v1/dashboard/overview",
                headers={"X-Reviewer-Key": _LEGACY_KEY, "X-Reviewer-ID": "legacy-user"},
            ).status_code
            == 401
        )

        # Expired token never echoed in error body.
        r_exp = client.get(
            "/api/v1/dashboard/overview",
            headers={"Authorization": f"Bearer {expired_tok}"},
        )
        assert r_exp.status_code == 401
        assert expired_tok not in r_exp.text


def test_hybrid_mode_no_fallback_from_invalid_jwt_to_legacy_key() -> None:
    priv, jwk = _make_rsa_keypair("k1")
    cache, _ = _mock_jwks_cache([jwk])
    hybrid_settings = _make_settings(mode="hybrid")
    verifier = OIDCVerifier(settings=hybrid_settings, jwks_cache=cache)
    app = create_app()
    app.dependency_overrides[get_db] = lambda: MagicMock()

    bad_tok = _sign(priv, kid="k1", exp_delta=timedelta(minutes=-5))

    with (
        patch("app.modules.approvals.dependencies.get_settings", return_value=hybrid_settings),
        patch("app.modules.approvals.dependencies.get_oidc_verifier", return_value=verifier),
        patch("app.modules.dashboard.router._dashboard_service") as mock_dash,
        TestClient(app) as client,
    ):
        mock_dash.get_overview.return_value = {
            "total_agents": 0,
            "active_agents": 0,
            "inactive_agents": 0,
            "total_actions": 0,
            "actions_awaiting_approval": 0,
            "actions_approved": 0,
            "actions_rejected": 0,
            "actions_executing": 0,
            "actions_escalated": 0,
            "successful_executions": 0,
            "failed_executions": 0,
            "unknown_executions": 0,
            "pending_recovery_decisions": 0,
        }
        # Legacy shared key still works during migration.
        assert (
            client.get(
                "/api/v1/dashboard/overview",
                headers={"X-Reviewer-Key": _LEGACY_KEY, "X-Reviewer-ID": "legacy-ops"},
            ).status_code
            == 200
        )
        # Dual headers rejected 401 AMBIGUOUS_AUTH_HEADERS.
        r_both = client.get(
            "/api/v1/dashboard/overview",
            headers={
                "Authorization": f"Bearer {bad_tok}",
                "X-Reviewer-Key": _LEGACY_KEY,
                "X-Reviewer-ID": "legacy-ops",
            },
        )
        assert r_both.status_code == 401
        assert r_both.json()["error"]["code"] == "AMBIGUOUS_AUTH_HEADERS"

        # Invalid JWT strictly fails 401 without falling back.
        assert (
            client.get(
                "/api/v1/dashboard/overview",
                headers={"Authorization": f"Bearer {bad_tok}"},
            ).status_code
            == 401
        )


def test_production_rejects_non_oidc_reviewer_auth() -> None:
    # Settings validation fails closed for legacy_shared_key and hybrid in production.
    with pytest.raises(ValidationError, match="REVIEWER_AUTH_MODE"):
        _make_settings(mode="legacy_shared_key", app_env="production", with_oidc=False)
    with pytest.raises(ValidationError, match="REVIEWER_AUTH_MODE"):
        _make_settings(mode="hybrid", app_env="production", with_oidc=True)

    # Valid production OIDC configuration succeeds.
    prod_oidc = _make_settings(mode="oidc", app_env="production", with_oidc=True)
    assert prod_oidc.reviewer_auth_mode == "oidc"

    # Non-production environments retain legacy_shared_key and hybrid support.
    assert _make_settings(mode="legacy_shared_key", app_env="development").reviewer_auth_mode == (
        "legacy_shared_key"
    )
    assert _make_settings(mode="hybrid", app_env="test", with_oidc=True).reviewer_auth_mode == (
        "hybrid"
    )

    # Defense-in-depth: lifespan startup also fails closed if Settings validation was bypassed.
    bypassed = prod_oidc.model_copy(update={"reviewer_auth_mode": "legacy_shared_key"})
    app = create_app()
    with (
        patch("app.main.get_settings", return_value=bypassed),
        patch("app.main.configure_logging"),
        pytest.raises(RuntimeError, match="REVIEWER_AUTH_MODE=oidc"),
        TestClient(app),
    ):
        pass
