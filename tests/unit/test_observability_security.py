"""Unit & security tests for Week 7 Step 7G observability, metrics, redaction, CORS & edge."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExportResult
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace.status import Status, StatusCode
from pydantic import SecretStr, ValidationError
from starlette.datastructures import Headers

from app.core.config import Settings
from app.core.logging import JsonLogFormatter
from app.core.metrics import (
    HTTP_REQUESTS_TOTAL,
    RISK_SCORE_HISTOGRAM,
    WORKER_HEARTBEAT_TIMESTAMP,
    WORKER_JOB_QUEUE_DEPTH,
    record_http_request,
    render_metrics,
)
from app.core.rate_limit.dependencies import client_ip_identifier
from app.core.redaction import (
    SecretRedactionFilter,
    redact_string,
    redact_value,
)
from app.core.telemetry import (
    RedactingSpanExporter,
    configure_telemetry,
    extract_trace_context,
    inject_trace_headers,
    shutdown_telemetry,
)
from app.main import create_app
from app.workers.metrics_server import WorkerMetricsServer


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "app_env": "test",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_centralized_secret_redaction_patterns_and_nested_values() -> None:
    ag_key = "ag_" + "prd_" + "123456789." + ("A" * 24)
    stripe_key = "sk_" + "test_" + "51ExampleSecretValue123"
    wh_secret = "whsec_" + "ExampleWebhookSecret999"
    jwt_tok = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl"

    raw = (
        f"Bearer {ag_key} {stripe_key} {wh_secret} {jwt_tok} "
        "postgresql+psycopg://u:pw@db:5432/ag rediss://:rp@redis:6379/0 password=supersecret"
    )
    cleaned = redact_string(raw)
    for secret in (ag_key, stripe_key, wh_secret, jwt_tok, "pw@db", "rp@redis", "supersecret"):
        assert secret not in cleaned

    nested = {
        "authorization": "Bearer secret",
        "idempotency_key": "idem-private-123",
        "safe": {"note": f"bad {ag_key}"},
        "cookie": "sid=abc",
    }
    red = redact_value(nested)
    assert red["authorization"] == "[REDACTED]"
    assert red["idempotency_key"] == "[REDACTED]"
    assert red["cookie"] == "[REDACTED]"
    assert ag_key not in red["safe"]["note"]


def test_json_log_formatter_redacts_message_extras_and_exceptions() -> None:
    ag_key = "ag_" + "dev_" + "111222333." + ("B" * 24)
    record = logging.LogRecord(
        name="agentguard.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=1,
        msg="Auth failed for %s",
        args=(ag_key,),
        exc_info=None,
    )
    record.correlation_id = "corr_test_123"
    record.api_key = ag_key
    record.safe_count = 3

    try:
        raise RuntimeError(f"boom with {ag_key}")
    except RuntimeError:
        import sys

        record.exc_info = sys.exc_info()

    SecretRedactionFilter().filter(record)
    rendered = JsonLogFormatter().format(record)
    assert ag_key not in rendered
    parsed = json.loads(rendered)
    assert parsed["correlation_id"] == "corr_test_123"
    assert parsed["extra"]["api_key"] == "[REDACTED]"
    assert parsed["extra"]["safe_count"] == 3
    assert "[REDACTED]" in parsed["exception"]


def test_otel_redacting_span_exporter_and_w3c_propagation() -> None:
    inner_exporter = InMemorySpanExporter()
    redacting_exporter = RedactingSpanExporter(inner_exporter)
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(redacting_exporter))

    tracer = provider.get_tracer("test")
    ag_key = "ag_" + "stg_" + "999888777." + ("C" * 24)
    stripe_key = "sk_" + "test_" + "51SecretRefundKeyValue"
    with tracer.start_as_current_span("parent.op") as span:
        span.set_attribute("authorization", f"Bearer {ag_key}")
        span.set_attribute("safe.msg", f"seen {ag_key}")
        span.set_attribute("http.method", "POST")
        span.set_attribute("nested.list", [f"tok={stripe_key}", "safe"])
        span.record_exception(RuntimeError(f"boom {stripe_key}"))
        span.set_status(Status(StatusCode.ERROR, f"err with {ag_key}"))

    spans = inner_exporter.get_finished_spans()
    assert len(spans) == 1
    attrs = dict(spans[0].attributes or {})
    assert attrs["authorization"] == "[REDACTED]"
    assert ag_key not in str(attrs["safe.msg"])
    assert stripe_key not in str(attrs["nested.list"])
    assert attrs["http.method"] == "POST"
    assert ag_key not in (spans[0].status.description or "")
    # Exception event attributes MUST be redacted before export.
    exc_events = [ev for ev in spans[0].events if ev.name == "exception"]
    assert len(exc_events) == 1
    assert stripe_key not in str(dict(exc_events[0].attributes or {}))

    # Exporter failure MUST be contained and return SpanExportResult.FAILURE.
    failing_inner = InMemorySpanExporter()
    failing_wrapper = RedactingSpanExporter(failing_inner)
    with patch.object(failing_inner, "export", side_effect=RuntimeError("collector down")):
        assert failing_wrapper.export(spans) is SpanExportResult.FAILURE

    # W3C traceparent extraction & injection round-trip safely.
    ctx = extract_trace_context(
        {"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}
    )
    assert ctx is not None
    outbound: dict[str, str] = {}
    inject_trace_headers(outbound)
    assert isinstance(outbound, dict)

    # Exporter init failure must never crash configure_telemetry().
    with patch(
        "app.core.telemetry._build_exporter",
        side_effect=RuntimeError("collector down"),
    ):
        assert configure_telemetry(_settings(otel_enabled=True)) is None
    shutdown_telemetry()


def test_worker_metrics_server_independent_scrape_and_auth() -> None:
    import urllib.error
    import urllib.request

    token = "w" * 40
    WORKER_HEARTBEAT_TIMESTAMP.set(1700000000.0)
    WORKER_JOB_QUEUE_DEPTH.labels(status="DEAD_LETTERED").set(2)
    server = WorkerMetricsServer(host="127.0.0.1", port=0, auth_token=token)
    server.start()
    try:
        base = f"http://127.0.0.1:{server.bound_port}"
        with pytest.raises(urllib.error.HTTPError) as e_404:
            urllib.request.urlopen(f"{base}/other", timeout=3)
        assert e_404.value.code == 404

        with pytest.raises(urllib.error.HTTPError) as e_401:
            urllib.request.urlopen(f"{base}/metrics", timeout=3)
        assert e_401.value.code == 401

        # Duplicate Authorization headers must be rejected fail-closed.
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", server.bound_port, timeout=3)
        try:
            conn.putrequest("GET", "/metrics")
            conn.putheader("Authorization", f"Bearer {token}")
            conn.putheader("Authorization", f"Bearer {token}")
            conn.endheaders()
            assert conn.getresponse().status == 401
        finally:
            conn.close()

        req = urllib.request.Request(
            f"{base}/metrics",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
        assert "agentguard_worker_heartbeat_unix_seconds" in body
        assert 'agentguard_worker_jobs_by_status{status="DEAD_LETTERED"} 2.0' in body
        assert token not in body

        # Defense-in-depth: clearing token after start still fails closed with 401.
        server._expected_token = None
        with pytest.raises(urllib.error.HTTPError) as e_unset:
            urllib.request.urlopen(
                urllib.request.Request(
                    f"{base}/metrics",
                    headers={"Authorization": f"Bearer {token}"},
                ),
                timeout=3,
            )
        assert e_unset.value.code == 401
    finally:
        server.stop()


def test_worker_metrics_server_refuses_to_start_without_token() -> None:
    with pytest.raises(ValueError, match="METRICS_AUTH_TOKEN"):
        WorkerMetricsServer(host="127.0.0.1", port=0, auth_token=None)
    with pytest.raises(ValueError, match="METRICS_AUTH_TOKEN"):
        WorkerMetricsServer(host="127.0.0.1", port=0, auth_token="   ")
    with pytest.raises(ValidationError):
        _settings(app_env="staging", worker_metrics_enabled=True, metrics_auth_token=None)
    with pytest.raises(ValidationError):
        _settings(app_env="staging", metrics_enabled=True, metrics_auth_token=None)


def test_prometheus_metrics_registration_and_secret_free_output() -> None:
    record_http_request(
        method="GET", route="/api/v1/actions", status_code=200, duration_seconds=0.05
    )
    RISK_SCORE_HISTOGRAM.observe(42)
    payload, content_type = render_metrics()
    text = payload.decode("utf-8")
    assert "text/plain" in content_type
    assert "agentguard_http_requests_total" in text
    assert "agentguard_risk_score_bucket" in text
    assert HTTP_REQUESTS_TOTAL is not None
    assert "ag_dev_" not in text
    assert "sk_test_" not in text


def test_edge_config_validation_cors_and_trusted_proxy() -> None:
    prod_oidc = {
        "app_env": "production",
        "reviewer_auth_mode": "oidc",
        "oidc_issuer": "https://idp.example.com/",
        "oidc_audience": "agentguard-api",
        "oidc_jwks_url": "https://idp.example.com/.well-known/jwks.json",
    }
    with pytest.raises(ValidationError):
        _settings(cors_allowed_origins=["*"], cors_allow_credentials=True)
    with pytest.raises(ValidationError):
        _settings(**prod_oidc, metrics_enabled=True, metrics_auth_token=None)
    with pytest.raises(ValidationError):
        _settings(**prod_oidc, worker_metrics_enabled=True, metrics_auth_token=None)
    with pytest.raises(ValidationError):
        _settings(**prod_oidc, otel_console_exporter=True)
    with pytest.raises(ValidationError):
        _settings(trusted_proxy_cidrs=["not-a-cidr"])

    untrusted_req = SimpleNamespace(
        headers=Headers(raw=[(b"x-forwarded-for", b"203.0.113.9")]),
        client=SimpleNamespace(host="198.51.100.7"),
    )
    with patch("app.core.rate_limit.dependencies.get_settings", return_value=_settings()):
        assert client_ip_identifier(untrusted_req) == "ip:198.51.100.7"  # type: ignore[arg-type]

    # Direct client outside trusted_proxy_cidrs cannot spoof X-Forwarded-For even when configured.
    trusted_settings = _settings(trusted_proxy_cidrs=["10.0.0.0/8"])
    with patch("app.core.rate_limit.dependencies.get_settings", return_value=trusted_settings):
        assert client_ip_identifier(untrusted_req) == "ip:198.51.100.7"  # type: ignore[arg-type]

        # Single trusted proxy appending real IP: ignore spoofed leftmost IP.
        spoofed_req = SimpleNamespace(
            headers=Headers(raw=[(b"x-forwarded-for", b"1.2.3.4, 203.0.113.9")]),
            client=SimpleNamespace(host="10.0.0.2"),
        )
        assert client_ip_identifier(spoofed_req) == "ip:203.0.113.9"  # type: ignore[arg-type]

        # Multiple trusted proxies: skip right-most trusted hops, return first untrusted client IP.
        multi_hop_req = SimpleNamespace(
            headers=Headers(raw=[(b"x-forwarded-for", b"1.2.3.4, 203.0.113.9, 10.0.0.3")]),
            client=SimpleNamespace(host="10.0.0.2"),
        )
        assert client_ip_identifier(multi_hop_req) == "ip:203.0.113.9"  # type: ignore[arg-type]

        # Separate X-Forwarded-For headers from appending proxies traverse combined right-to-left.
        multi_header_req = SimpleNamespace(
            headers=Headers(
                raw=[
                    (b"x-forwarded-for", b"1.2.3.4"),
                    (b"x-forwarded-for", b"203.0.113.11, 10.0.0.4"),
                ]
            ),
            client=SimpleNamespace(host="10.0.0.2"),
        )
        assert client_ip_identifier(multi_header_req) == "ip:203.0.113.11"  # type: ignore[arg-type]

        # Malformed hop stops traversal safely and never trusts addresses further left.
        malformed_req = SimpleNamespace(
            headers=Headers(raw=[(b"x-forwarded-for", b"1.2.3.4, not-an-ip")]),
            client=SimpleNamespace(host="10.0.0.2"),
        )
        assert client_ip_identifier(malformed_req) == "ip:10.0.0.2"  # type: ignore[arg-type]

        # Standard single-proxy XFF ending in trusted hop still yields client IP.
        trusted_req = SimpleNamespace(
            headers=Headers(raw=[(b"x-forwarded-for", b"203.0.113.9, 10.0.0.2")]),
            client=SimpleNamespace(host="10.0.0.2"),
        )
        assert client_ip_identifier(trusted_req) == "ip:203.0.113.9"  # type: ignore[arg-type]


def test_health_readiness_and_protected_metrics_endpoint() -> None:
    token = "m" * 40
    app = create_app()
    cfg_disabled = _settings(metrics_enabled=False)
    cfg_enabled = _settings(metrics_enabled=True, metrics_auth_token=SecretStr(token))

    with (
        patch("app.main.get_settings", return_value=cfg_disabled),
        patch("app.main.check_database_connection", return_value=True),
        patch("app.main._check_redis_advisory", return_value="unavailable"),
        TestClient(app) as client,
    ):
        assert client.get("/health").status_code == 200
        # Redis outage MUST NOT fail readiness (diagnosis/reconciliation stay online).
        ready = client.get("/ready")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ready",
            "checks": {"database": "ok", "redis": "unavailable"},
        }
        assert client.get("/metrics").status_code == 404

    with (
        patch("app.main.get_settings", return_value=cfg_enabled),
        patch("app.main.check_database_connection", return_value=False),
        patch("app.main._check_redis_advisory", return_value="ok"),
        TestClient(app) as client,
    ):
        assert client.get("/health").status_code == 200
        assert client.get("/ready").status_code == 503
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        ok = client.get("/metrics", headers={"Authorization": f"Bearer {token}"})
        assert ok.status_code == 200
        assert "agentguard_http_requests_total" in ok.text
