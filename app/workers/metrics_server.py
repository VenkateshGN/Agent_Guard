"""Dedicated internal Prometheus HTTP scrape server for standalone worker processes.

Each worker replica exposes its own ``GET /metrics`` endpoint so Prometheus scrapes every
process independently with standard ``instance`` labels (never sharing an in-memory Python
CollectorRegistry across separate processes).
"""

from __future__ import annotations

import contextlib
import hmac
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.core.logging import get_logger
from app.core.metrics import render_metrics

logger = get_logger(__name__)


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with daemon threads, reuse_address, and bounded concurrency."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        max_concurrent_requests: int = 8,
    ) -> None:
        self._semaphore = threading.BoundedSemaphore(max_concurrent_requests)
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address) -> None:
        if not self._semaphore.acquire(blocking=False):
            with contextlib.suppress(OSError):
                request.settimeout(1.0)
            with contextlib.suppress(OSError):
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\n"
                    b"Connection: close\r\n\r\n"
                )
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._semaphore.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._semaphore.release()


class WorkerMetricsServer:
    """Minimal bearer-token-protected Prometheus scrape server running on a daemon thread."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        auth_token: str | None,
        socket_timeout_seconds: float = 5.0,
        max_concurrent_requests: int = 8,
    ) -> None:
        if auth_token is None or not auth_token.strip():
            raise ValueError("METRICS_AUTH_TOKEN is required to start WorkerMetricsServer.")
        if socket_timeout_seconds <= 0:
            raise ValueError("socket_timeout_seconds must be > 0.")
        if max_concurrent_requests < 1:
            raise ValueError("max_concurrent_requests must be >= 1.")
        self._host = host
        self._port = port
        self._expected_token: bytes | None = auth_token.encode("utf-8")
        self._socket_timeout_seconds = socket_timeout_seconds
        self._max_concurrent_requests = max_concurrent_requests
        self._server: _BoundedThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self._port
        return int(self._server.server_address[1])

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            timeout = server_ref._socket_timeout_seconds

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path != "/metrics":
                    self.send_response(404)
                    self.end_headers()
                    return
                expected_token = server_ref._expected_token
                if expected_token is None:
                    self.send_response(401)
                    self.end_headers()
                    return
                auth_values = self.headers.get_all("Authorization")
                if not auth_values or len(auth_values) != 1:
                    self.send_response(401)
                    self.end_headers()
                    return
                parts = auth_values[0].split(" ")
                if (
                    len(parts) != 2
                    or parts[0].lower() != "bearer"
                    or not parts[1]
                    or not hmac.compare_digest(parts[1].encode("utf-8"), expected_token)
                ):
                    self.send_response(401)
                    self.end_headers()
                    return
                payload, content_type = render_metrics()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        return _Handler

    def start(self) -> None:
        self._server = _BoundedThreadingHTTPServer(
            (self._host, self._port),
            self._make_handler(),
            max_concurrent_requests=self._max_concurrent_requests,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="ag-worker-metrics",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Worker metrics endpoint started",
            extra={"host": self._host, "port": self.bound_port},
        )

    def stop(self) -> None:
        server = self._server
        thread = self._thread
        self._server = None
        self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=3.0)
