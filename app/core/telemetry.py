"""Production-oriented OpenTelemetry tracing with public-API export-time secret redaction.

Sanitization happens inside ``RedactingSpanExporter`` by reconstructing public
``ReadableSpan`` / ``Event`` / ``Status`` objects before delegating to the real exporter.
Zero private OpenTelemetry SDK internals (such as ``_dict`` or ``_lock``) are accessed.

Exporter errors never interrupt requests, execution, verification, or reconciliation.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from contextlib import contextmanager, suppress
from typing import Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.propagate import extract, inject
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
from opentelemetry.trace.status import Status
from sqlalchemy import Engine, event

from app.core.config import Settings
from app.core.logging import get_logger
from app.core.redaction import REDACTED, is_sensitive_key, redact_string

logger = get_logger(__name__)

_lock = threading.Lock()
_configured = False
_provider: TracerProvider | None = None
_instrumented_engines: set[int] = set()


def _sanitize_attr_value(value: Any, *, key: str | None = None, _depth: int = 0) -> Any:
    """Recursively sanitize OpenTelemetry attribute values using public Python types."""
    if _depth > 6:
        return "[TRUNCATED]"
    if key is not None and is_sensitive_key(key):
        return REDACTED
    if isinstance(value, str):
        return redact_string(value)
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize_attr_value(v, key=str(k), _depth=_depth + 1) for k, v in value.items()
        }
    if isinstance(value, tuple):
        return tuple(_sanitize_attr_value(item, _depth=_depth + 1) for item in value)
    if isinstance(value, list):
        return [_sanitize_attr_value(item, _depth=_depth + 1) for item in value]
    return value


def _sanitize_attrs(attrs: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not attrs:
        return None
    return {str(key): _sanitize_attr_value(val, key=str(key)) for key, val in attrs.items()}


def redact_span(span: ReadableSpan) -> ReadableSpan:
    """Return a new public ReadableSpan with redacted attributes, events, and status."""
    sanitized_events = tuple(
        Event(
            name=ev.name,
            attributes=_sanitize_attrs(ev.attributes),
            timestamp=ev.timestamp,
        )
        for ev in (span.events or ())
    )
    status_desc = span.status.description
    sanitized_status = (
        Status(span.status.status_code, redact_string(status_desc))
        if isinstance(status_desc, str) and status_desc
        else span.status
    )
    return ReadableSpan(
        name=span.name,
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes=_sanitize_attrs(span.attributes),
        events=sanitized_events,
        links=span.links,
        kind=span.kind,
        instrumentation_scope=span.instrumentation_scope,
        status=sanitized_status,
        start_time=span.start_time,
        end_time=span.end_time,
    )


class RedactingSpanExporter(SpanExporter):
    """Public-API SpanExporter wrapper that redacts every span before export."""

    def __init__(self, inner: SpanExporter) -> None:
        self._inner = inner

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            sanitized = [redact_span(span) for span in spans]
            return self._inner.export(sanitized)
        except Exception as exc:  # noqa: BLE001 — telemetry must never crash callers
            logger.warning("OpenTelemetry span export failed: %s", exc.__class__.__name__)
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        with suppress(Exception):
            self._inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        try:
            return self._inner.force_flush(timeout_millis)
        except Exception:  # noqa: BLE001
            return False


def _build_exporter(settings: Settings) -> SpanExporter | None:
    if settings.otel_console_exporter:
        return ConsoleSpanExporter()
    if settings.otel_exporter_otlp_endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

        return OTLPSpanExporter(
            endpoint=settings.otel_exporter_otlp_endpoint,
            timeout=settings.otel_exporter_timeout_seconds,
        )
    return None


def configure_telemetry(
    settings: Settings,
    *,
    service_name: str | None = None,
) -> TracerProvider | None:
    """Initialize OpenTelemetry TracerProvider idempotently when OTEL_ENABLED=true."""
    global _configured, _provider
    with _lock:
        if not settings.otel_enabled:
            return None
        if _configured and _provider is not None:
            return _provider

        try:
            resource = Resource.create(
                {
                    "service.name": service_name or settings.otel_service_name,
                    "service.version": settings.app_version,
                    "deployment.environment": settings.app_env,
                }
            )
            sampler = ParentBased(TraceIdRatioBased(settings.otel_sample_ratio))
            provider = TracerProvider(resource=resource, sampler=sampler)

            exporter = _build_exporter(settings)
            if exporter is not None:
                provider.add_span_processor(BatchSpanProcessor(RedactingSpanExporter(exporter)))

            trace.set_tracer_provider(provider)
            _provider = provider
            _configured = True
            return provider
        except Exception as exc:  # noqa: BLE001 — exporter failure must never block startup
            logger.warning("OpenTelemetry initialization failed: %s", exc.__class__.__name__)
            return None


def shutdown_telemetry() -> None:
    """Flush and shut down the configured TracerProvider cleanly."""
    global _configured, _provider
    with _lock:
        if _provider is not None:
            with suppress(Exception):
                _provider.shutdown()
            _provider = None
            _configured = False


def get_tracer(name: str = "agentguard") -> trace.Tracer:
    """Return an OpenTelemetry tracer (safe no-op when telemetry is disabled)."""
    return trace.get_tracer(name)


def current_trace_fields() -> dict[str, str]:
    """Return active hex trace_id and span_id if currently inside a valid span context."""
    span = trace.get_current_span()
    ctx = span.get_span_context() if span is not None else None
    if ctx is None or not ctx.is_valid:
        return {}
    return {
        "trace_id": format(ctx.trace_id, "032x"),
        "span_id": format(ctx.span_id, "016x"),
    }


def extract_trace_context(headers: Mapping[str, str]) -> Context:
    """Extract W3C traceparent/tracestate context from incoming HTTP headers."""
    return extract(dict(headers))


def inject_trace_headers(headers: dict[str, str]) -> dict[str, str]:
    """Inject W3C traceparent/tracestate headers into outbound HTTP requests."""
    inject(headers)
    return headers


def instrument_sqlalchemy_engine(engine: Engine) -> None:
    """Attach lightweight, parameter-free SQLAlchemy span listeners (idempotent per engine)."""
    eng_id = id(engine)
    with _lock:
        if eng_id in _instrumented_engines:
            return
        _instrumented_engines.add(eng_id)

    tracer = get_tracer("agentguard.db")

    @event.listens_for(engine, "before_cursor_execute")
    def _before_exec(conn, _cursor, statement, _parameters, _context, _executemany):
        try:
            op = statement.strip().split(" ", 1)[0].upper() if statement else "SQL"
            if len(op) > 16 or not op.isalpha():
                op = "SQL"
            cm = tracer.start_as_current_span(f"db.{op.lower()}")
            span = cm.__enter__()
            span.set_attribute("db.system", "postgresql")
            span.set_attribute("db.operation", op)
            conn.info.setdefault("_ag_otel_spans", []).append(cm)
        except Exception:  # noqa: BLE001
            pass

    @event.listens_for(engine, "after_cursor_execute")
    def _after_exec(conn, _cursor, _statement, _parameters, _context, _executemany):
        stack = conn.info.get("_ag_otel_spans")
        if stack:
            with suppress(Exception):
                stack.pop().__exit__(None, None, None)

    @event.listens_for(engine, "handle_error")
    def _on_error(exc_ctx):
        stack = exc_ctx.connection.info.get("_ag_otel_spans") if exc_ctx.connection else None
        if stack:
            with suppress(Exception):
                stack.pop().__exit__(
                    type(exc_ctx.original_exception),
                    exc_ctx.original_exception,
                    None,
                )


@contextmanager
def safe_span(name: str, *, attributes: dict[str, str | int | float | bool] | None = None):
    """Create a span safely without risking sensitive keys or telemetry-induced failures."""
    tracer = get_tracer()
    with tracer.start_as_current_span(name) as span:
        if attributes:
            for key, val in attributes.items():
                if is_sensitive_key(key):
                    continue
                safe_val = redact_string(val) if isinstance(val, str) else val
                span.set_attribute(key, safe_val)
        yield span
