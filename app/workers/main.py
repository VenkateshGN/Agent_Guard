"""Standalone entry point for the AgentGuard background worker process.

Usage: ``uv run python -m app.workers.main``
Completely independent from the FastAPI request lifecycle.
"""

from __future__ import annotations

import signal
import sys

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.core.rate_limit.redis_client import reset_redis_client
from app.core.telemetry import (
    configure_telemetry,
    instrument_sqlalchemy_engine,
    shutdown_telemetry,
)
from app.db.session import dispose_engine, get_engine, get_session_factory
from app.workers.metrics_server import WorkerMetricsServer
from app.workers.runner import WorkerRunner

logger = get_logger(__name__)


def _make_shutdown_handler(
    runner: WorkerRunner,
    recorded_signals: list[int],
) -> object:
    """Return an async-signal-safe handler that defers logging out of signal context."""

    def _handle_shutdown(signum: int, _frame: object) -> None:
        recorded_signals.append(signum)
        runner.request_stop()

    return _handle_shutdown


def main() -> int:
    settings = get_settings()
    configure_logging(
        log_level=settings.log_level,
        app_env=settings.app_env,
        service_name=f"{settings.otel_service_name}-worker",
    )
    configure_telemetry(settings, service_name=f"{settings.otel_service_name}-worker")
    if settings.otel_enabled:
        instrument_sqlalchemy_engine(get_engine())

    metrics_server: WorkerMetricsServer | None = None
    if settings.worker_metrics_enabled:
        metrics_server = WorkerMetricsServer(
            host=settings.worker_metrics_host,
            port=settings.worker_metrics_port,
            auth_token=(
                settings.metrics_auth_token.get_secret_value()
                if settings.metrics_auth_token is not None
                else None
            ),
        )
        metrics_server.start()

    runner = WorkerRunner(settings=settings, session_factory=get_session_factory())
    recorded_signals: list[int] = []
    handle_shutdown = _make_shutdown_handler(runner, recorded_signals)

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            signal.signal(sig, handle_shutdown)  # type: ignore[arg-type]

    try:
        runner.run_forever()
    finally:
        if recorded_signals:
            logger.info(
                "Received shutdown signal %s; finished draining active jobs",
                recorded_signals[0],
                extra={"worker_id": runner.worker_id, "signal_count": len(recorded_signals)},
            )
        if metrics_server is not None:
            metrics_server.stop()
        shutdown_telemetry()
        reset_redis_client()
        dispose_engine()
    return 0


if __name__ == "__main__":
    sys.exit(main())
