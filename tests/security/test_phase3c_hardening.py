"""Focused security and reliability tests for Week 9 Phase 3C (M-09, M-08, L-02, L-04)."""

from __future__ import annotations

import json
import logging
import sys
import time
from decimal import Decimal
from types import MappingProxyType
from unittest.mock import MagicMock, patch
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from pydantic import BaseModel, ConfigDict, SecretStr, ValidationError

from app.core.config import Settings
from app.core.exceptions import AuthenticationError
from app.core.logging import JsonLogFormatter, RedactingTextFormatter
from app.core.oidc import JWKSCache, OIDCVerifier, _jwk_to_public_key
from app.core.redaction import (
    REDACTED,
    SecretRedactionFilter,
    is_sensitive_key,
    redact_string,
    redact_value,
)
from app.core.telemetry import _build_exporter, _sanitize_attrs
from app.core.url_security import validate_outbound_url
from app.main import _register_exception_handlers
from app.modules.dashboard.filters import sanitize_audit_event_data, sanitize_reason_text
from app.modules.execution.adapters.base import (
    AdapterOutcome,
    ExecutionCommand,
    ReconciliationOutcome,
    VerificationCommand,
    VerificationOutcome,
    VerificationReasonCode,
)
from app.modules.execution.adapters.registry import build_adapter_registry
from app.modules.execution.adapters.stripe_refund import (
    MAX_STRIPE_RESPONSE_BYTES,
    StripeRefundTestAdapter,
)
from app.modules.execution.expected_state import ExpectedStateStatus, build_expected_state
from app.modules.safety.secrets import check_sensitive_value


def _base_settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://u:p@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "app_env": "test",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _prod_base(**overrides) -> dict:
    data = {
        "app_env": "production",
        "reviewer_auth_mode": "oidc",
        "oidc_issuer": "https://idp.example.com",
        "oidc_audience": "agentguard-api",
        "oidc_jwks_url": "https://idp.example.com/.well-known/jwks.json",
        "rate_limit_enabled": True,
        "metrics_enabled": False,
        "worker_metrics_enabled": False,
    }
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# M-09: Secret Redaction & Configuration Exposure
# ---------------------------------------------------------------------------


def test_m09_redis_url_is_secret_str_and_masked_in_repr_and_dump() -> None:
    secret_pw = "SuperSecretRedisPw99"
    s = _base_settings(redis_url=f"rediss://default:{secret_pw}@redis.internal:6380/0")
    assert isinstance(s.redis_url, SecretStr)
    assert secret_pw not in repr(s)
    assert secret_pw not in str(s)
    assert secret_pw not in str(s.model_dump())
    assert s.redis_url.get_secret_value() == f"rediss://default:{secret_pw}@redis.internal:6380/0"


def test_m09_sensitive_keys_hyphen_normalization_and_no_span_id_false_positive() -> None:
    assert is_sensitive_key("X-API-Key") is True
    assert is_sensitive_key("X-Reviewer-Key") is True
    assert is_sensitive_key("card-number") is True
    assert is_sensitive_key("set-cookie") is True
    assert is_sensitive_key("pan") is True
    assert is_sensitive_key("card_pan") is True
    assert is_sensitive_key("user-pan") is True

    # Must NOT mask normal telemetry/business keys containing the substring "pan".
    for benign in ("span_id", "span", "company", "expand", "panel_id"):
        assert is_sensitive_key(benign) is False, f"False positive on {benign!r}"

    attrs = _sanitize_attrs({"span_id": "abc123def456", "X-API-Key": "secret-val"})
    assert attrs is not None
    assert attrs["span_id"] == "abc123def456"
    assert attrs["X-API-Key"] == REDACTED


def test_m09_missing_patterns_and_mapping_support() -> None:
    fake_exec = "ag_" + "exec_" + ("0123abcd" * 4)
    fake_ghp = "ghp_" + ("z" * 24)
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_slack = "xoxb-" + "1234567890-abcdef"
    fake_google = "AIza" + ("B" * 24)
    fake_rk = "rk_" + "test_" + "SyntheticRestrictedKey123"
    fake_pem = (
        "-----BEGIN " + "RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA12345\n"
        "-----END " + "RSA PRIVATE KEY-----"
    )
    fake_db = "mysql+pymysql://admin:dbpw@db:3306/app"
    fake_mongo = "mongodb+srv://u:mongopw@cluster.local/db"
    fake_amqp = "amqps://u:amqppw@broker.local:5671/vhost"

    raw = (
        f"exec={fake_exec} gh={fake_ghp} aws={fake_aws} slack={fake_slack} "
        f"google={fake_google} rk={fake_rk} db={fake_db} mongo={fake_mongo} amqp={fake_amqp} "
        "api_key: colon_secret_1 x-reviewer-key: rev_secret_2 "
        "idempotency_key=idem_secret_3 pepper=pep_secret_4\n"
        f"{fake_pem}"
    )
    cleaned = redact_string(raw)
    for secret in (
        fake_exec,
        fake_ghp,
        fake_aws,
        fake_slack,
        fake_google,
        fake_rk,
        "dbpw",
        "mongopw",
        "amqppw",
        "colon_secret_1",
        "rev_secret_2",
        "idem_secret_3",
        "pep_secret_4",
        "MIIEowIBAAKCAQEA12345",
    ):
        assert secret not in cleaned, f"Secret leaked: {secret}"
    assert "api_key: [REDACTED]" in cleaned
    assert "x-reviewer-key: [REDACTED]" in cleaned

    # Mapping (non-dict) support in redact_value.
    readonly = MappingProxyType({"x-api-key": "topsecret", "span_id": "s123"})
    red = redact_value(readonly)
    assert red["x-api-key"] == REDACTED
    assert red["span_id"] == "s123"


def test_m09_text_and_json_formatters_redact_tracebacks_and_stack_info() -> None:
    fake_bearer = "Bearer " + "SyntheticJwtValue123456"
    fake_redis = "rediss://default:redispw@redis:6380/0"

    record = logging.LogRecord(
        name="agentguard.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Failure occurred",
        args=(),
        exc_info=None,
    )
    try:
        raise RuntimeError(f"leak {fake_bearer} and {fake_redis}")
    except RuntimeError:
        record.exc_info = sys.exc_info()
    record.stack_info = f"Stack frame with {fake_bearer}"

    SecretRedactionFilter().filter(record)

    text_out = RedactingTextFormatter().format(record)
    assert "SyntheticJwtValue123456" not in text_out
    assert "redispw" not in text_out
    assert REDACTED in text_out

    json_out = JsonLogFormatter().format(record)
    parsed = json.loads(json_out)
    assert "SyntheticJwtValue123456" not in json_out
    assert "redispw" not in json_out
    assert REDACTED in parsed["exception"]
    assert REDACTED in parsed["stack"]


def test_m09_dashboard_and_safety_redaction_alignment() -> None:
    fake_db = "postgresql+psycopg://u:pgpw@db:5432/ag"
    fake_redis = "rediss://:rdpw@redis:6379/0"
    fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl"
    fake_rk = "rk_" + "test_" + "SyntheticRestricted12345"
    fake_wh = "whsec_" + "SyntheticWebhookSecret99"

    dirty = f"Err {fake_db} {fake_redis} {fake_jwt} {fake_rk} {fake_wh}"
    cleaned = sanitize_reason_text(dirty)
    for leaked in ("pgpw", "rdpw", fake_jwt, fake_rk, fake_wh):
        assert leaked not in cleaned

    # Unsafe discrepancy tokens dropped; inline secret in string fallback redacted.
    sanitized_audit = sanitize_audit_event_data(
        {
            "discrepancies": [
                {"field_name": "amount", "reason_code": "AMOUNT_MISMATCH"},
                {"field_name": "bad field with spaces!", "reason_code": "OK"},
                {"field_name": "x" * 129, "reason_code": "OK"},
            ],
            "error_type": f"Bearer {'Z' * 20}",
        }
    )
    assert sanitized_audit["discrepancies"] == [
        {"field_name": "amount", "reason_code": "AMOUNT_MISMATCH"}
    ]
    assert "Z" * 20 not in sanitized_audit["error_type"]

    assert check_sensitive_value(fake_rk, "payload.key") is not None
    assert check_sensitive_value(fake_wh, "payload.hook") is not None


class _StrictValidationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str


def test_m09_validation_and_http_exception_responses_redacted() -> None:
    app = FastAPI()
    _register_exception_handlers(app)

    @app.post("/echo")
    def echo(body: _StrictValidationBody) -> dict[str, str]:
        return {"name": body.name}

    @app.get("/boom")
    def boom() -> None:
        raise HTTPException(
            status_code=400,
            detail="Failed with postgresql+psycopg://u:pgsecret@db/ag",
        )

    client = TestClient(app)
    fake_key_name = "sk_" + "test_" + "ForbiddenFieldSecret123"
    res_val = client.post("/echo", json={"name": "ok", fake_key_name: "1"})
    assert res_val.status_code == 422
    assert fake_key_name not in res_val.text
    assert REDACTED in res_val.text

    res_http = client.get("/boom")
    assert res_http.status_code == 400
    assert "pgsecret" not in res_http.text
    assert REDACTED in res_http.text


# ---------------------------------------------------------------------------
# M-08: Outbound URL Validation & OTLP Policy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://",
        "https:///path",
        "https://user:pass@idp.example.com/jwks",
        "https://idp.example.com/jwks#fragment",
        "https://idp.example.com/jwks?foo=bar",
        "https://idp.example.com/jwks\nHeader: x",
        "https://idp.example.com:99999/jwks",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/jwks",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/jwks",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://0.0.0.0/jwks",
        "https://[::]/jwks",
    ],
)
def test_m08_validate_outbound_url_rejects_unsafe_inputs(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_outbound_url(bad_url, name="TEST_URL", allow_http=True, allow_query=False)


def test_m08_production_otlp_opt_in_does_not_weaken_oidc_or_stripe() -> None:
    # Default production rejects HTTP OTLP.
    with pytest.raises(ValidationError):
        _base_settings(
            **_prod_base(
                otel_enabled=True,
                otel_exporter_otlp_endpoint="http://otel-collector:4318/v1/traces",
            )
        )

    # Explicit opt-in permits internal HTTP OTLP in production/staging.
    s_opt_in = _base_settings(
        **_prod_base(
            otel_enabled=True,
            otel_allow_insecure_http=True,
            otel_exporter_otlp_endpoint="http://otel-collector:4318/v1/traces",
        )
    )
    assert s_opt_in.otel_allow_insecure_http is True

    # Opt-in NEVER weakens OIDC JWKS or Stripe in staging/production.
    with pytest.raises(ValidationError):
        _base_settings(
            **_prod_base(
                otel_allow_insecure_http=True,
                oidc_jwks_url="http://idp.example.com/jwks",
            )
        )

    with pytest.raises(ValidationError):
        _base_settings(
            app_env="staging",
            otel_allow_insecure_http=True,
            stripe_refund_adapter_enabled=True,
            stripe_test_api_key=SecretStr("sk_" + "test_" + "StagingKey123456"),
            stripe_api_base_url="http://api.stripe.com",
        )

    # Dev/test loopback HTTP remains supported.
    dev_s = _base_settings(
        app_env="development",
        otel_exporter_otlp_endpoint="http://127.0.0.1:4318/v1/traces",
        stripe_refund_adapter_enabled=True,
        stripe_test_api_key=SecretStr("sk_" + "test_" + "DevKey1234567890"),
        stripe_api_base_url="http://127.0.0.1:9110",
        oidc_jwks_url="http://127.0.0.1:9000/jwks",
    )
    assert dev_s.stripe_api_base_url == "http://127.0.0.1:9110"

    # Private RFC1918 HTTPS collector remains allowed.
    priv_s = _base_settings(
        **_prod_base(otel_exporter_otlp_endpoint="https://10.0.1.25:4318/v1/traces")
    )
    assert priv_s.otel_exporter_otlp_endpoint == "https://10.0.1.25:4318/v1/traces"


def test_m08_adapter_and_jwks_cache_defense_in_depth_and_otlp_timeout() -> None:
    fake_key = "sk_" + "test_" + "UnitDefenseKey12345"
    with pytest.raises(ValueError):
        StripeRefundTestAdapter(
            api_key=fake_key,
            api_base_url="http://api.stripe.com",
            allow_http=False,
        )
    with pytest.raises(ValueError):
        StripeRefundTestAdapter(
            api_key=fake_key,
            api_base_url="https://169.254.169.254",
        )
    with pytest.raises(ValueError):
        JWKSCache(jwks_url="http://idp.example.com/jwks", allow_http=False)
    with pytest.raises(ValueError):
        JWKSCache(jwks_url="https://169.254.169.254/jwks")

    # Staging build_adapter_registry rejects HTTP Stripe base URL and accepts HTTPS.
    with pytest.raises(ValueError):
        build_adapter_registry(
            _base_settings(
                app_env="staging",
                stripe_refund_adapter_enabled=True,
                stripe_test_api_key=SecretStr(fake_key),
                stripe_api_base_url="http://api.stripe.com",
            )
        )
    staging_reg = build_adapter_registry(
        _base_settings(
            app_env="staging",
            stripe_refund_adapter_enabled=True,
            stripe_test_api_key=SecretStr(fake_key),
            stripe_api_base_url="https://api.stripe.com",
        )
    )
    assert staging_reg.get("payment.refund") is not None

    # OTLPSpanExporter receives explicit bounded timeout.
    settings = _base_settings(
        otel_enabled=True,
        otel_exporter_otlp_endpoint="https://otel.example.com/v1/traces",
        otel_exporter_timeout_seconds=7.5,
    )
    mock_exporter_cls = MagicMock()
    with patch(
        "opentelemetry.exporter.otlp.proto.http.trace_exporter.OTLPSpanExporter",
        mock_exporter_cls,
    ):
        _build_exporter(settings)
    mock_exporter_cls.assert_called_once_with(
        endpoint="https://otel.example.com/v1/traces",
        timeout=7.5,
    )


# ---------------------------------------------------------------------------
# L-02: Stripe Response Bounds & JWK / JWT Validation
# ---------------------------------------------------------------------------


def _stripe_cmd(payload: dict | None = None) -> ExecutionCommand:
    return ExecutionCommand(
        execution_id=uuid4(),
        attempt_id=uuid4(),
        attempt_number=1,
        action_id=uuid4(),
        agent_id=uuid4(),
        agent_environment="test",
        action_type="payment.refund",
        idempotency_key="ag_exec_test_phase3c",
        payload=payload
        or {
            "payment_intent_id": "pi_3Phase3CTest123",
            "amount": 1500,
            "currency": "usd",
        },
        context={},
        correlation_id="corr_p3c",
        timeout_seconds=5.0,
    )


def test_l02_stripe_oversized_success_error_and_get_responses_fail_safe() -> None:
    fake_key = "sk_" + "test_" + "BoundedRespKey12345"
    huge_body = b'{"padding":"' + (b"x" * (MAX_STRIPE_RESPONSE_BYTES + 1024)) + b'"}'

    # Oversized 200 -> UNKNOWN / MalformedStripeResponse (never SUCCEEDED).
    a_ok = StripeRefundTestAdapter(
        api_key=fake_key,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(200, content=huge_body, headers={})
        ),
    )
    res_ok = a_ok.execute(_stripe_cmd())
    assert res_ok.outcome is AdapterOutcome.UNKNOWN
    assert res_ok.error_type == "MalformedStripeResponse"

    # Oversized 400 error -> UNKNOWN / UnexpectedStripeResponse (never falsely FAILED).
    a_err = StripeRefundTestAdapter(
        api_key=fake_key,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(400, content=huge_body, headers={})
        ),
    )
    res_err = a_err.execute(_stripe_cmd())
    assert res_err.outcome is AdapterOutcome.UNKNOWN
    assert res_err.error_type == "UnexpectedStripeResponse"

    # Declared oversized Content-Length on GET -> INDETERMINATE / UNAVAILABLE.
    a_get = StripeRefundTestAdapter(
        api_key=fake_key,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                content=b"{}",
                headers={"content-length": str(MAX_STRIPE_RESPONSE_BYTES + 1)},
            )
        ),
    )
    assert (
        a_get.reconcile(
            idempotency_key="ag_exec_test_phase3c",
            external_reference="re_3Oversized12345",
        )
        is ReconciliationOutcome.INDETERMINATE
    )


def test_l02_jwk_strength_and_alg_kty_validation() -> None:
    rsa_1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    jwk_1024 = json.loads(RSAAlgorithm.to_jwk(rsa_1024.public_key()))
    jwk_1024.update({"kid": "weak-rsa", "use": "sig", "alg": "RS256"})
    assert _jwk_to_public_key(jwk_1024) is None

    ec_p384 = ec.generate_private_key(ec.SECP384R1())
    jwk_p384 = json.loads(ECAlgorithm.to_jwk(ec_p384.public_key()))
    jwk_p384.update({"kid": "p384-ec", "use": "sig", "alg": "ES256"})
    assert _jwk_to_public_key(jwk_p384) is None

    rsa_2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_mismatch = json.loads(RSAAlgorithm.to_jwk(rsa_2048.public_key()))
    jwk_mismatch.update({"kid": "mismatch", "use": "sig", "alg": "ES256"})
    assert _jwk_to_public_key(jwk_mismatch) is None

    jwk_disallowed = json.loads(RSAAlgorithm.to_jwk(rsa_2048.public_key()))
    jwk_disallowed.update({"kid": "rs384", "use": "sig", "alg": "RS384"})
    assert _jwk_to_public_key(jwk_disallowed) is None

    jwk_valid = json.loads(RSAAlgorithm.to_jwk(rsa_2048.public_key()))
    jwk_valid.update({"kid": "good-rsa", "use": "sig", "alg": "RS256"})
    assert _jwk_to_public_key(jwk_valid) is not None


def test_l02_jwt_typ_header_allowlist() -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})

    mock_client = httpx.Client(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"keys": [jwk]}))
    )
    settings = _base_settings(
        reviewer_auth_mode="oidc",
        oidc_issuer="https://idp.example.com",
        oidc_audience="agentguard-api",
        oidc_jwks_url="https://idp.example.com/.well-known/jwks.json",
    )
    verifier = OIDCVerifier(
        settings=settings,
        jwks_cache=JWKSCache(
            jwks_url="https://idp.example.com/.well-known/jwks.json",
            http_client=mock_client,
        ),
    )

    def _mint(typ: str | None) -> str:
        now = int(time.time())
        headers: dict[str, str] = {"kid": "k1"}
        if typ is not None:
            headers["typ"] = typ
        claims = {
            "iss": "https://idp.example.com",
            "aud": "agentguard-api",
            "sub": "reviewer-1",
            "iat": now,
            "exp": now + 300,
            "roles": ["reviewer"],
        }
        return jwt.encode(claims, priv, algorithm="RS256", headers=headers)

    # Accepted types: missing, JWT, at+jwt.
    assert verifier.verify_token(_mint(None)).subject == "reviewer-1"
    assert verifier.verify_token(_mint("JWT")).subject == "reviewer-1"
    assert verifier.verify_token(_mint("at+jwt")).subject == "reviewer-1"

    # Unsupported typ rejected.
    with pytest.raises(AuthenticationError):
        verifier.verify_token(_mint("logout+jwt"))


# ---------------------------------------------------------------------------
# L-04: Expected-State & Refund Target Verification
# ---------------------------------------------------------------------------


def test_l04_expected_state_optional_order_id_with_stripe_target_and_currency_norm() -> None:
    res = build_expected_state(
        action_type="payment.refund",
        requested_payload={
            "payment_intent_id": "pi_3Phase3CTarget1",
            "amount": 1500,
            "currency": " usd ",
        },
        external_reference="re_3TargetCheck123",
    )
    assert res.status is ExpectedStateStatus.READY
    assert res.expected_state == {
        "payment_intent_id": "pi_3Phase3CTarget1",
        "amount": "1500",
        "expected_status": "refunded",
        "currency": "USD",
        "external_reference": "re_3TargetCheck123",
    }

    # Existing mock refund compatibility (order_id + Decimal amount, no Stripe target).
    mock_res = build_expected_state(
        action_type="payment.refund",
        requested_payload={"order_id": "ord-1", "amount": Decimal("10.50"), "currency": "eur"},
    )
    assert mock_res.status is ExpectedStateStatus.READY
    assert mock_res.expected_state["currency"] == "EUR"
    assert mock_res.expected_state["order_id"] == "ord-1"
    assert mock_res.expected_state["amount"] == "10.5"


def test_l04_stripe_verify_checks_payment_intent_and_charge_targets() -> None:
    fake_key = "sk_" + "test_" + "VerifyTargetKey1234"
    adapter_pi = StripeRefundTestAdapter(
        api_key=fake_key,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "id": "re_3VerifyTarget1",
                    "status": "succeeded",
                    "amount": 1500,
                    "currency": "usd",
                    "payment_intent": "pi_3DifferentIntent",
                },
            )
        ),
    )
    expected_pi = build_expected_state(
        action_type="payment.refund",
        requested_payload={
            "payment_intent_id": "pi_3ExpectedIntent",
            "amount": 1500,
            "currency": "usd",
        },
        external_reference="re_3VerifyTarget1",
    )
    v_pi = adapter_pi.verify(
        VerificationCommand(
            execution_id=uuid4(),
            action_id=uuid4(),
            action_type="payment.refund",
            idempotency_key="ag_exec_pi",
            agent_environment="test",
            external_reference="re_3VerifyTarget1",
            expected_state=expected_pi.expected_state,
            correlation_id="corr_pi",
            timeout_seconds=5.0,
        )
    )
    assert v_pi.outcome is VerificationOutcome.DISCREPANCY
    assert v_pi.discrepancies[0].field_name == "payment_intent_id"
    assert v_pi.discrepancies[0].reason_code is VerificationReasonCode.TARGET_MISMATCH

    adapter_ch = StripeRefundTestAdapter(
        api_key=fake_key,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "id": "re_3VerifyTarget2",
                    "status": "succeeded",
                    "amount": 1500,
                    "currency": "usd",
                    "charge": "ch_3DifferentCharge",
                },
            )
        ),
    )
    expected_ch = build_expected_state(
        action_type="payment.refund",
        requested_payload={
            "charge_id": "ch_3ExpectedCharge",
            "amount": 1500,
            "currency": "usd",
        },
        external_reference="re_3VerifyTarget2",
    )
    v_ch = adapter_ch.verify(
        VerificationCommand(
            execution_id=uuid4(),
            action_id=uuid4(),
            action_type="payment.refund",
            idempotency_key="ag_exec_ch",
            agent_environment="test",
            external_reference="re_3VerifyTarget2",
            expected_state=expected_ch.expected_state,
            correlation_id="corr_ch",
            timeout_seconds=5.0,
        )
    )
    assert v_ch.outcome is VerificationOutcome.DISCREPANCY
    assert v_ch.discrepancies[0].field_name == "charge_id"
    assert v_ch.discrepancies[0].reason_code is VerificationReasonCode.TARGET_MISMATCH

    # Missing order_id with matching Stripe target -> VERIFIED.
    adapter_ok = StripeRefundTestAdapter(
        api_key=fake_key,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                200,
                json={
                    "id": "re_3VerifyTarget3",
                    "status": "succeeded",
                    "amount": 1500,
                    "currency": "usd",
                    "payment_intent": "pi_3ExpectedIntent",
                },
            )
        ),
    )
    expected_ok = build_expected_state(
        action_type="payment.refund",
        requested_payload={
            "payment_intent_id": "pi_3ExpectedIntent",
            "amount": 1500,
            "currency": "usd",
        },
        external_reference="re_3VerifyTarget3",
    )
    v_ok = adapter_ok.verify(
        VerificationCommand(
            execution_id=uuid4(),
            action_id=uuid4(),
            action_type="payment.refund",
            idempotency_key="ag_exec_ok",
            agent_environment="test",
            external_reference="re_3VerifyTarget3",
            expected_state=expected_ok.expected_state,
            correlation_id="corr_ok",
            timeout_seconds=5.0,
        )
    )
    assert v_ok.outcome is VerificationOutcome.VERIFIED
