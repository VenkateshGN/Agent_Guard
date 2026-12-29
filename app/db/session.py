"""Synchronous SQLAlchemy 2.0 engine, session factory, and connectivity helpers."""

import threading
from collections.abc import Generator

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_engine_lock = threading.Lock()
_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def build_connect_args(settings: Settings) -> dict[str, object]:
    """Build psycopg 3 connect and PostgreSQL session timeout arguments."""
    options = (
        f"-c statement_timeout={settings.database_statement_timeout_ms} "
        f"-c lock_timeout={settings.database_lock_timeout_ms} "
        f"-c idle_in_transaction_session_timeout={settings.database_idle_in_transaction_timeout_ms}"
    )
    return {
        "connect_timeout": settings.database_connect_timeout_seconds,
        "options": options,
    }


def get_engine() -> Engine:
    """Lazily create and cache the process-wide synchronous SQLAlchemy Engine."""
    if _engine is None:
        with _engine_lock:
            return _init_engine_unlocked()
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Lazily create and cache the SQLAlchemy sessionmaker bound to the active engine."""
    global _session_factory
    if _session_factory is None:
        with _engine_lock:
            if _session_factory is None:
                engine = _engine if _engine is not None else _init_engine_unlocked()
                _session_factory = sessionmaker(
                    bind=engine,
                    autoflush=False,
                    autocommit=False,
                    expire_on_commit=False,
                )
    return _session_factory


def _init_engine_unlocked() -> Engine:
    global _engine
    if _engine is None:
        settings = get_settings()
        _engine = create_engine(
            settings.database_url.get_secret_value(),
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout=settings.database_pool_timeout,
            pool_recycle=settings.database_pool_recycle_seconds,
            pool_pre_ping=settings.database_pool_pre_ping,
            echo=settings.database_echo,
            connect_args=build_connect_args(settings),
        )
    return _engine


def dispose_engine() -> None:
    """Dispose the active engine pool and reset cached references (used on shutdown/tests)."""
    global _engine, _session_factory
    with _engine_lock:
        if _engine is not None:
            _engine.dispose()
        _engine = None
        _session_factory = None


def get_db() -> Generator[Session, None, None]:
    """Yield a database session per request, rolling back on unhandled exceptions."""
    session = get_session_factory()()
    try:
        yield session
    except Exception:
        try:
            session.rollback()
        except SQLAlchemyError as rollback_exc:
            logger.warning(
                "Session rollback failed after exception: %s",
                rollback_exc.__class__.__name__,
            )
        raise
    finally:
        session.close()


def check_database_connection() -> bool:
    """Verify PostgreSQL connectivity using a lightweight SELECT 1 query."""
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError as exc:
        logger.warning("Database readiness check failed: %s", exc.__class__.__name__)
        return False
