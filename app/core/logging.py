"""Structured logging configuration with global secret redaction and trace context."""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from app.core.config import AppEnv, LogLevel
from app.core.redaction import SecretRedactionFilter, redact_string, redact_value

_RESERVED_RECORD_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)

_service_name = "AgentGuard"
_app_env = "development"


def _safe_json_default(obj: Any) -> Any:
    """Serialize non-JSON-native objects safely with secret redaction."""
    if isinstance(obj, bytes):
        return redact_string(obj.decode("utf-8", errors="replace"))
    if isinstance(obj, (set, frozenset)):
        return [redact_value(item) for item in obj]
    return redact_string(str(obj))


class JsonLogFormatter(logging.Formatter):
    """Render log records as single-line redacted JSON with correlation and trace IDs."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "service": _service_name,
            "environment": _app_env,
            "logger": record.name,
            "message": redact_string(record.getMessage()),
        }
        try:
            from app.core.telemetry import current_trace_fields

            trace_fields = current_trace_fields()
            if trace_fields:
                payload.update(trace_fields)
        except Exception:  # noqa: BLE001 — telemetry must never break logging
            pass

        extras = {
            key: redact_value(value, key=key)
            for key, value in record.__dict__.items()
            if key not in _RESERVED_RECORD_ATTRS and not key.startswith("_")
        }
        if extras:
            if "correlation_id" in extras:
                payload["correlation_id"] = extras.pop("correlation_id")
            if extras:
                payload["extra"] = extras
        if record.exc_info:
            payload["exception"] = redact_string(self.formatException(record.exc_info))
        elif record.exc_text:
            payload["exception"] = redact_string(record.exc_text)
        if record.stack_info:
            payload["stack"] = redact_string(self.formatStack(record.stack_info))
        return json.dumps(payload, default=_safe_json_default)


class RedactingTextFormatter(logging.Formatter):
    """Plain-text formatter for development/test that redacts tracebacks and stack info."""

    def formatException(self, ei: Any) -> str:  # noqa: N802 — logging.Formatter override
        return redact_string(super().formatException(ei))

    def formatStack(self, stack_info: str) -> str:  # noqa: N802 — logging.Formatter override
        return redact_string(super().formatStack(stack_info))


def configure_logging(
    log_level: LogLevel,
    app_env: AppEnv,
    *,
    service_name: str = "AgentGuard",
) -> None:
    """Configure root logging cleanly with global secret redaction and no duplicate handlers."""
    global _service_name, _app_env
    _service_name = service_name
    _app_env = app_env

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(SecretRedactionFilter())
    if app_env in ("staging", "production"):
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(
            RedactingTextFormatter(
                fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S%z",
            )
        )

    root_logger.handlers.clear()
    root_logger.addHandler(handler)

    if log_level != "DEBUG":
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger under the application namespace."""
    return logging.getLogger(name)
