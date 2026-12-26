"""Dedicated internal Prometheus HTTP scrape server for standalone worker processes.

Each worker replica exposes its own ``GET /metrics`` endpoint so Prometheus scrapes every
process independently with standard ``instance`` labels (never sharing an in-memory Python
CollectorRegistry across separate processes).
"""

from __future__ import annotations

import hmac
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.core.logging import get_logger
from app.core.metrics import render_metrics

logger = get_logger(__name__)


class WorkerMetricsServer:
    """Minimal bearer-token-protected Prometheus scrape server running on a daemon thread."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        auth_token: str | None,
    ) -> None:
        if auth_token is None or not auth_token.strip():
            raise ValueError("METRICS_AUTH_TOKEN is required to start WorkerMetricsServer.")
        self._host = host
        self._port = port
        self._expected_token: bytes | None = auth_token.encode("utf-8")
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self._port
        return int(self._server.server_address[1])

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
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
        self._server = ThreadingHTTPServer((self._host, self._port), self._make_handler())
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
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
