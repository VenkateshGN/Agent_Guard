"""FastAPI application entry point for AgentGuard."""

import hmac
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError as FastAPIRequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import get_settings
from app.core.exceptions import AgentGuardError, InternalServerError
from app.core.http_middleware import RequestBodySizeLimitMiddleware, SecurityHeadersMiddleware
from app.core.logging import configure_logging, get_logger
from app.core.metrics import DEPENDENCY_HEALTH, record_http_request, render_metrics
from app.core.rate_limit.exceptions import RateLimitExceededError
from app.core.rate_limit.redis_client import get_redis_client, reset_redis_client
from app.core.redaction import redact_string
from app.core.telemetry import (
    configure_telemetry,
    extract_trace_context,
    get_tracer,
    instrument_sqlalchemy_engine,
    shutdown_telemetry,
)
from app.db.session import check_database_connection, dispose_engine, get_engine
from app.modules.approvals.router import router as approvals_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.diagnosis.router import router as diagnosis_router
from app.modules.evaluation.router import router as evaluation_router
from app.modules.execution.router import router as execution_router
from app.modules.gateway.router import router as gateway_router
from app.modules.recovery.router import router as recovery_router

logger = get_logger(__name__)


def _request_correlation_id(request: Request) -> str:
    """Return the safe request correlation ID stored on request.state."""
    existing = getattr(request.state, "correlation_id", None)
    if isinstance(existing, str) and existing:
        return existing
    generated = f"corr_{uuid4()}"
    request.state.correlation_id = generated
    return generated


def _error_response(exc: AgentGuardError, correlation_id: str) -> JSONResponse:
    """Build a canonical JSON error response with X-Correlation-ID header."""
    return JSONResponse(
        status_code=exc.status_code,
        content=exc.to_response_payload(correlation_id),
        headers={"X-Correlation-ID": correlation_id},
    )


def _http_error_code(status_code: int) -> str:
    return {
        400: "BAD_REQUEST",
        401: "INVALID_API_KEY",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        409: "CONFLICT",
        413: "PAYLOAD_TOO_LARGE",
        422: "VALIDATION_ERROR",
    }.get(status_code, "HTTP_ERROR")


def _register_exception_handlers(application: FastAPI) -> None:
    """Attach canonical error handlers that never leak SQL, tracebacks, or secrets."""

    @application.exception_handler(RateLimitExceededError)
    async def handle_rate_limit_error(
        request: Request,
        exc: RateLimitExceededError,
    ) -> JSONResponse:
        correlation_id = _request_correlation_id(request)
        headers = exc.decision.to_headers(include_retry_after=True)
        headers["X-Correlation-ID"] = correlation_id
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.to_response_payload(correlation_id),
            headers=headers,
        )

    @application.exception_handler(AgentGuardError)
    async def handle_agentguard_error(request: Request, exc: AgentGuardError) -> JSONResponse:
        correlation_id = _request_correlation_id(request)
        return _error_response(exc, correlation_id)

    @application.exception_handler(FastAPIRequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: FastAPIRequestValidationError,
    ) -> JSONResponse:
        correlation_id = _request_correlation_id(request)
        # Strip raw `input` values and redact `loc`/`msg` so secrets are never echoed back.
        sanitized_errors = [
            {
                "loc": [redact_string(str(part)) for part in err.get("loc", ())],
                "type": err.get("type", "value_error"),
                "msg": redact_string(str(err.get("msg", "Invalid value."))),
            }
            for err in exc.errors()
        ]
        # Malformed JSON body errors return 400; schema/field validation errors return 422.
        is_json_decode = any(err.get("type") == "json_invalid" for err in exc.errors())
        status_code = status.HTTP_400_BAD_REQUEST if is_json_decode else 422
        code = "BAD_REQUEST" if is_json_decode else "VALIDATION_ERROR"
        message = "Malformed JSON request body." if is_json_decode else "Request validation failed."
        error = AgentGuardError(
            message=message,
            code=code,
            status_code=status_code,
            details={"errors": sanitized_errors},
        )
        return _error_response(error, correlation_id)

    @application.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        correlation_id = _request_correlation_id(request)
        safe_message = (
            redact_string(exc.detail) if isinstance(exc.detail, str) else "Request failed."
        )
        error = AgentGuardError(
            message=safe_message,
            code=_http_error_code(exc.status_code),
            status_code=exc.status_code,
        )
        return _error_response(error, correlation_id)

    @application.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        correlation_id = _request_correlation_id(request)
        logger.error(
            "Unhandled server exception: %s",
            exc.__class__.__name__,
            extra={"correlation_id": correlation_id},
        )
        return _error_response(InternalServerError(), correlation_id)


def _check_redis_advisory() -> str:
    """Best-effort advisory Redis check (never fails readiness or exposes credentials)."""
    try:
        client = get_redis_client(get_settings())
        return "ok" if client.ping() else "degraded"
    except Exception:  # noqa: BLE001 — Redis outage must not block diagnosis/reconciliation
        return "unavailable"


def _verify_metrics_bearer(request: Request) -> bool:
    settings = get_settings()
    if settings.metrics_auth_token is None:
        return False
    auth_values = request.headers.getlist("authorization")
    if len(auth_values) != 1:
        return False
    parts = auth_values[0].split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        return False
    expected = settings.metrics_auth_token.get_secret_value().encode("utf-8")
    supplied = parts[1].encode("utf-8")
    return hmac.compare_digest(supplied, expected)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize logging/telemetry on startup and dispose resources cleanly on shutdown."""
    settings = get_settings()
    configure_logging(
        log_level=settings.log_level,
        app_env=settings.app_env,
        service_name=settings.otel_service_name,
    )
    configure_telemetry(settings)
    if settings.otel_enabled:
        instrument_sqlalchemy_engine(get_engine())
    logger.info(
        "Starting %s v%s in %s mode",
        settings.app_name,
        settings.app_version,
        settings.app_env,
    )
    if settings.app_env == "production" and settings.reviewer_auth_mode != "oidc":
        raise RuntimeError(
            f"Refusing to start in production with REVIEWER_AUTH_MODE="
            f"{settings.reviewer_auth_mode!r}; REVIEWER_AUTH_MODE=oidc is required."
        )
    if settings.app_env == "production" and not settings.rate_limit_enabled:
        raise RuntimeError("Refusing to start in production with RATE_LIMIT_ENABLED=false.")
    yield
    shutdown_telemetry()
    reset_redis_client()
    dispose_engine()
    logger.info("Shutting down %s", settings.app_name)


def create_app() -> FastAPI:
    """Create and configure the AgentGuard FastAPI application instance."""
    settings = get_settings()
    is_production = settings.app_env == "production"
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI Agent Safety, Execution Monitoring and Intelligent Recovery Middleware",
        lifespan=lifespan,
        docs_url=None if is_production else "/docs",
        redoc_url=None if is_production else "/redoc",
        openapi_url=None if is_production else "/openapi.json",
    )

    if settings.cors_allowed_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_allowed_origins),
            allow_credentials=settings.cors_allow_credentials,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "Idempotency-Key",
                "X-Correlation-ID",
                "X-Reviewer-ID",
                "X-Reviewer-Key",
                "X-CSRF-Token",
            ],
            expose_headers=[
                "X-Correlation-ID",
                "Idempotent-Replay",
                "Retry-After",
                "X-RateLimit-Limit",
                "X-RateLimit-Remaining",
                "X-RateLimit-Reset",
            ],
        )

    @application.middleware("http")
    async def correlation_id_middleware(request: Request, call_next):
        started = time.monotonic()
        correlation_id = f"corr_{uuid4()}"
        request.state.correlation_id = correlation_id
        parent_ctx = extract_trace_context(request.headers)
        tracer = get_tracer("agentguard.http")
        with tracer.start_as_current_span(f"http.{request.method}", context=parent_ctx) as span:
            response = await call_next(request)
            route = request.scope.get("route")
            route_tmpl = getattr(route, "path", None) or "unmatched"
            span.set_attribute("http.method", request.method)
            span.set_attribute("http.route", route_tmpl)
            span.set_attribute("http.status_code", response.status_code)
            record_http_request(
                method=request.method,
                route=route_tmpl,
                status_code=response.status_code,
                duration_seconds=time.monotonic() - started,
            )
        if "X-Correlation-ID" not in response.headers:
            response.headers["X-Correlation-ID"] = getattr(
                request.state, "correlation_id", correlation_id
            )
        return response

    _register_exception_handlers(application)
    application.include_router(gateway_router)
    application.include_router(evaluation_router)
    application.include_router(approvals_router)
    application.include_router(execution_router)
    application.include_router(diagnosis_router)
    application.include_router(recovery_router)
    application.include_router(dashboard_router)

    @application.get("/health", tags=["Health"])
    def health_check() -> dict[str, str]:
        """Liveness probe — always independent of database or external dependency state."""
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.app_version,
            "environment": settings.app_env,
        }

    @application.get("/ready", tags=["Health"])
    def readiness_check() -> JSONResponse:
        """Readiness probe — verifies PostgreSQL; reports advisory Redis state safely."""
        db_ok = check_database_connection()
        redis_status = _check_redis_advisory()
        DEPENDENCY_HEALTH.labels(dependency="postgresql").set(1 if db_ok else 0)
        DEPENDENCY_HEALTH.labels(dependency="redis").set(1 if redis_status == "ok" else 0)
        if db_ok:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ready",
                    "checks": {"database": "ok", "redis": redis_status},
                },
            )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "not_ready",
                "checks": {"database": "unavailable", "redis": redis_status},
            },
        )

    @application.get("/metrics", include_in_schema=False)
    def metrics_endpoint(request: Request) -> Response:
        """Bearer-token-protected Prometheus metrics scrape endpoint."""
        active_settings = get_settings()
        if not active_settings.metrics_enabled:
            return Response(status_code=status.HTTP_404_NOT_FOUND)
        if not _verify_metrics_bearer(request):
            return Response(status_code=status.HTTP_401_UNAUTHORIZED)
        payload, content_type = render_metrics()
        return Response(content=payload, media_type=content_type)

    # Outer pure ASGI middleware (last added = outermost):
    # RequestBodySizeLimitMiddleware runs BEFORE FastAPI/BaseHTTPMiddleware JSON parsing,
    # and SecurityHeadersMiddleware wraps every HTTP response including 400/413/5xx errors.
    application.add_middleware(
        RequestBodySizeLimitMiddleware,
        max_bytes=settings.max_request_body_bytes,
    )
    application.add_middleware(
        SecurityHeadersMiddleware,
        enable_hsts=is_production,
    )

    return application


app = create_app()
