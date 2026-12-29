"""Unit tests for PH-09 (worker OTel service.name) and PH-10 (WorkerMetricsServer hardening)."""

from __future__ import annotations

import socket
import time
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from unittest.mock import MagicMock, patch

import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.telemetry import configure_telemetry, shutdown_telemetry
from app.workers.metrics_server import WorkerMetricsServer, _BoundedThreadingHTTPServer


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "app_env": "test",
        "otel_enabled": True,
        "otel_service_name": "agentguard",
        "otel_exporter_otlp_endpoint": None,
        "otel_console_exporter": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_configure_telemetry_supports_distinct_worker_service_name() -> None:
    shutdown_telemetry()
    try:
        provider = configure_telemetry(_settings(), service_name="agentguard-worker")
        assert provider is not None
        assert provider.resource.attributes["service.name"] == "agentguard-worker"
    finally:
        shutdown_telemetry()

    try:
        api_provider = configure_telemetry(_settings())
        assert api_provider is not None
        assert api_provider.resource.attributes["service.name"] == "agentguard"
    finally:
        shutdown_telemetry()


def test_worker_metrics_server_bounds_concurrency_and_times_out_stalled_clients() -> None:
    token = "m" * 40
    srv = WorkerMetricsServer(
        host="127.0.0.1",
        port=0,
        auth_token=token,
        socket_timeout_seconds=0.5,
        max_concurrent_requests=1,
    )
    srv.start()
    port = srv.bound_port
    stalled: socket.socket | None = None
    overflow: socket.socket | None = None
    try:
        # Hold the single allowed connection open without sending a request.
        stalled = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        time.sleep(0.05)

        # Second concurrent client must immediately receive 503 instead of spawning unbounded work.
        overflow = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        overflow_resp = overflow.recv(1024)
        assert b"503 Service Unavailable" in overflow_resp

        # Stalled client times out server-side and frees the slot; valid scrape then succeeds.
        time.sleep(0.65)
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as ok_sock:
            ok_sock.sendall(
                f"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n"
                "Connection: close\r\n\r\n".encode("ascii")
            )
            data = ok_sock.recv(4096)
        assert b"200 OK" in data

        # Shutdown completes rapidly even if another client is still connected.
        with socket.create_connection(("127.0.0.1", port), timeout=2.0):
            started = time.monotonic()
            srv.stop()
            assert time.monotonic() - started < 4.0
    finally:
        for sock in (stalled, overflow):
            if sock is not None:
                sock.close()
        srv.stop()


def test_worker_main_passes_distinct_worker_service_name_to_telemetry() -> None:
    import app.workers.main as worker_main

    cfg = _settings(worker_enabled=False, worker_metrics_enabled=False, otel_service_name="ag")
    with (
        patch.object(worker_main, "get_settings", return_value=cfg),
        patch.object(worker_main, "configure_logging"),
        patch.object(worker_main, "configure_telemetry") as mock_otel,
        patch.object(worker_main, "instrument_sqlalchemy_engine"),
        patch.object(worker_main, "get_engine"),
        patch.object(worker_main, "get_session_factory"),
        patch.object(worker_main, "shutdown_telemetry"),
        patch.object(worker_main, "reset_redis_client"),
        patch.object(worker_main, "dispose_engine"),
        patch.object(worker_main.signal, "signal"),
    ):
        assert worker_main.main() == 0
    mock_otel.assert_called_once_with(cfg, service_name="ag-worker")


def test_worker_metrics_server_releases_semaphore_on_thread_start_failure() -> None:
    srv = _BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        BaseHTTPRequestHandler,
        max_concurrent_requests=1,
    )
    try:
        with (
            patch.object(
                ThreadingMixIn,
                "process_request",
                side_effect=RuntimeError("can't start new thread"),
            ),
            pytest.raises(RuntimeError, match="can't start new thread"),
        ):
            srv.process_request(MagicMock(), ("127.0.0.1", 12345))

        # Permit must be restored exactly once (re-acquire succeeds; second acquire fails).
        assert srv._semaphore.acquire(blocking=False) is True
        assert srv._semaphore.acquire(blocking=False) is False
        srv._semaphore.release()
    finally:
        srv.server_close()


def test_worker_metrics_server_sets_timeout_before_sending_503() -> None:
    srv = _BoundedThreadingHTTPServer(
        ("127.0.0.1", 0),
        BaseHTTPRequestHandler,
        max_concurrent_requests=1,
    )
    call_order: list[str] = []
    fake_request = MagicMock()
    fake_request.settimeout.side_effect = lambda val: call_order.append(f"settimeout:{val}")
    fake_request.sendall.side_effect = lambda _data: call_order.append("sendall")
    # Hold the sole permit to force the saturated 503 rejection path.
    assert srv._semaphore.acquire(blocking=False) is True
    try:
        with patch.object(srv, "shutdown_request") as mock_shutdown:
            srv.process_request(fake_request, ("127.0.0.1", 12345))
        assert call_order == ["settimeout:1.0", "sendall"]
        sent_payload = fake_request.sendall.call_args.args[0]
        assert b"503 Service Unavailable" in sent_payload
        mock_shutdown.assert_called_once_with(fake_request)

        # settimeout OSError must be handled safely without aborting shutdown_request.
        fake_request_err = MagicMock()
        fake_request_err.settimeout.side_effect = OSError("bad fd")
        with patch.object(srv, "shutdown_request") as mock_shutdown_err:
            srv.process_request(fake_request_err, ("127.0.0.1", 12346))
        mock_shutdown_err.assert_called_once_with(fake_request_err)
    finally:
        srv._semaphore.release()
        srv.server_close()
