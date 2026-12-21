"""FastAPI application entry point for AgentGuard."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, status
from fastapi.responses import JSONResponse

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.db.session import check_database_connection, dispose_engine

logger = get_logger(__name__)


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
