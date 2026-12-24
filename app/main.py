"""FastAPI application entry point for AgentGuard."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError as FastAPIRequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import get_settings
from app.core.exceptions import AgentGuardError, InternalServerError
from app.core.logging import configure_logging, get_logger
from app.db.session import check_database_connection, dispose_engine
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
        422: "VALIDATION_ERROR",
    }.get(status_code, "HTTP_ERROR")


def _register_exception_handlers(application: FastAPI) -> None:
    """Attach canonical error handlers that never leak SQL, tracebacks, or secrets."""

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
        # Strip raw `input` values so secrets/payloads are never echoed back in error responses.
        sanitized_errors = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "type": err.get("type", "value_error"),
                "msg": err.get("msg", "Invalid value."),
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
        safe_message = exc.detail if isinstance(exc.detail, str) else "Request failed."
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


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize logging on startup and dispose database resources cleanly on shutdown."""
    settings = get_settings()
    configure_logging(log_level=settings.log_level, app_env=settings.app_env)
    logger.info(
        "Starting %s v%s in %s mode",
        settings.app_name,
        settings.app_version,
        settings.app_env,
    )
    yield
    dispose_engine()
    logger.info("Shutting down %s", settings.app_name)


def create_app() -> FastAPI:
    """Create and configure the AgentGuard FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI Agent Safety, Execution Monitoring and Intelligent Recovery Middleware",
        lifespan=lifespan,
    )

    @application.middleware("http")
    async def correlation_id_middleware(request: Request, call_next):
        # Always attach a safe generated ID; gateway routes may override with a validated header
        # or the original stored correlation ID on idempotent replay.
        correlation_id = f"corr_{uuid4()}"
        request.state.correlation_id = correlation_id
        response = await call_next(request)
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
        """Readiness probe — verifies PostgreSQL reachability using SELECT 1."""
        if check_database_connection():
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={
                    "status": "ready",
                    "checks": {"database": "ok"},
                },
            )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "not_ready",
                "checks": {"database": "unavailable"},
            },
        )

    return application


app = create_app()
