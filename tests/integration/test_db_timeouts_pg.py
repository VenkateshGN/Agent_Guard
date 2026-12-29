"""Live PostgreSQL 16 integration tests for PH-08 DB timeouts, pool exhaustion, and recovery."""

from __future__ import annotations

import threading
import time

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import InternalError, OperationalError
from sqlalchemy.exc import TimeoutError as SATimeoutError

from app.core.config import get_settings
from app.db.session import build_connect_args


def _pg_url() -> str:
    return get_settings().database_url.get_secret_value()


def test_statement_timeout_cancels_slow_query_and_recovers() -> None:
    cfg = get_settings().model_copy(
        update={
            "database_statement_timeout_ms": 1_000,
            "database_lock_timeout_ms": 500,
            "database_idle_in_transaction_timeout_ms": 5_000,
        }
    )
    engine = create_engine(
        _pg_url(),
        pool_size=1,
        max_overflow=0,
        pool_pre_ping=True,
        connect_args=build_connect_args(cfg),
    )
    try:
        with (
            pytest.raises(OperationalError, match="statement timeout"),
            engine.connect() as conn,
        ):
            conn.execute(text("SELECT pg_sleep(5)"))

        # Same pool recovers cleanly immediately after timeout.
        with engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()


def test_lock_timeout_aborts_contended_for_update_query() -> None:
    cfg_holder = get_settings().model_copy(
        update={
            "database_statement_timeout_ms": 10_000,
            "database_lock_timeout_ms": 2_000,
            "database_idle_in_transaction_timeout_ms": 10_000,
        }
    )
    cfg_waiter = get_settings().model_copy(
        update={
            "database_statement_timeout_ms": 10_000,
            "database_lock_timeout_ms": 500,
            "database_idle_in_transaction_timeout_ms": 10_000,
        }
    )
    holder_engine = create_engine(_pg_url(), connect_args=build_connect_args(cfg_holder))
    waiter_engine = create_engine(_pg_url(), connect_args=build_connect_args(cfg_waiter))
    lock_id = 918273645
    try:
        with holder_engine.connect() as h_conn:
            h_conn.execute(text("SELECT pg_advisory_lock(:id)"), {"id": lock_id})
            try:
                started = time.monotonic()
                with (
                    pytest.raises(OperationalError, match="lock timeout"),
                    waiter_engine.connect() as w_conn,
                ):
                    w_conn.execute(text("SELECT pg_advisory_lock(:id)"), {"id": lock_id})
                elapsed = time.monotonic() - started
                assert elapsed < 3.0
            finally:
                h_conn.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": lock_id})
    finally:
        holder_engine.dispose()
        waiter_engine.dispose()


def test_idle_in_transaction_session_timeout_terminates_abandoned_tx() -> None:
    cfg = get_settings().model_copy(
        update={
            "database_statement_timeout_ms": 10_000,
            "database_lock_timeout_ms": 2_000,
            "database_idle_in_transaction_timeout_ms": 1_000,
        }
    )
    engine = create_engine(
        _pg_url(),
        pool_size=1,
        max_overflow=0,
        pool_pre_ping=True,
        connect_args=build_connect_args(cfg),
    )
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))  # opens transaction in SQLAlchemy 2.0
            time.sleep(1.6)
            with pytest.raises((OperationalError, InternalError)):
                conn.execute(text("SELECT 1"))

        # Pool reconnects cleanly on next checkout.
        with engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()


def test_pool_exhaustion_times_out_and_recovers_after_release() -> None:
    engine = create_engine(
        _pg_url(),
        pool_size=1,
        max_overflow=0,
        pool_timeout=1,
        pool_pre_ping=True,
        connect_args=build_connect_args(get_settings()),
    )
    held = threading.Event()
    release = threading.Event()

    def _hold_connection() -> None:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
            held.set()
            release.wait(timeout=5.0)

    try:
        t = threading.Thread(target=_hold_connection, daemon=True)
        t.start()
        assert held.wait(timeout=5.0)

        with pytest.raises(SATimeoutError), engine.connect() as conn:
            conn.execute(text("SELECT 1"))

        release.set()
        t.join(timeout=5.0)

        with engine.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()
