"""Deterministic unit tests for PH-08 database timeouts, pool config, and safe failures."""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.core.enums import BackgroundJobType, ExecutionAttemptStatus, ExecutionState
from app.db import session as db_session
from app.modules.execution.adapters.base import AdapterOutcome, AdapterResult
from app.modules.execution.service import ExecutionService
from app.workers.lease import ClaimedJob, LeaseHeartbeat


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "app_env": "test",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_database_timeout_defaults_and_validation() -> None:
    cfg = _settings()
    assert cfg.database_connect_timeout_seconds == 5
    assert cfg.database_pool_timeout == 30
    assert cfg.database_pool_recycle_seconds == 1800
    assert cfg.database_statement_timeout_ms == 15_000
    assert cfg.database_lock_timeout_ms == 5_000
    assert cfg.database_idle_in_transaction_timeout_ms == 30_000

    # lock_timeout must be strictly less than statement_timeout.
    with pytest.raises(ValidationError):
        _settings(database_lock_timeout_ms=15_000, database_statement_timeout_ms=15_000)
    with pytest.raises(ValidationError):
        _settings(database_lock_timeout_ms=20_000, database_statement_timeout_ms=15_000)


def test_build_connect_args_and_get_engine_wire_timeouts_and_recycle() -> None:
    cfg = _settings(
        database_connect_timeout_seconds=7,
        database_pool_recycle_seconds=900,
        database_statement_timeout_ms=12_000,
        database_lock_timeout_ms=3_000,
        database_idle_in_transaction_timeout_ms=25_000,
    )
    args = db_session.build_connect_args(cfg)
    assert args["connect_timeout"] == 7
    assert "-c statement_timeout=12000" in str(args["options"])
    assert "-c lock_timeout=3000" in str(args["options"])
    assert "-c idle_in_transaction_session_timeout=25000" in str(args["options"])

    fake_engine = MagicMock()
    db_session.dispose_engine()
    try:
        with (
            patch.object(db_session, "get_settings", return_value=cfg),
            patch.object(db_session, "create_engine", return_value=fake_engine) as mock_create,
        ):
            e1 = db_session.get_engine()
            e2 = db_session.get_engine()
            assert e1 is fake_engine and e2 is fake_engine
            mock_create.assert_called_once()
            kwargs = mock_create.call_args.kwargs
            assert kwargs["pool_recycle"] == 900
            assert kwargs["pool_pre_ping"] is True
            assert kwargs["connect_args"] == args
    finally:
        db_session.dispose_engine()


def test_get_engine_is_thread_safe_single_init() -> None:
    fake_engine = MagicMock()
    barrier = threading.Barrier(4)
    results: list[object] = []
    db_session.dispose_engine()

    def _worker() -> None:
        barrier.wait(timeout=5.0)
        results.append(db_session.get_engine())

    try:
        with (
            patch.object(db_session, "get_settings", return_value=_settings()),
            patch.object(db_session, "create_engine", return_value=fake_engine) as mock_create,
        ):
            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
            assert mock_create.call_count == 1
            assert all(item is fake_engine for item in results)
    finally:
        db_session.dispose_engine()


def test_get_db_rollback_error_does_not_mask_original_exception() -> None:
    fake_session = MagicMock()
    fake_session.rollback.side_effect = OperationalError("ROLLBACK", {}, Exception("socket dead"))
    fake_factory = MagicMock(return_value=fake_session)

    with patch.object(db_session, "get_session_factory", return_value=fake_factory):
        gen = db_session.get_db()
        yielded = next(gen)
        assert yielded is fake_session
        with pytest.raises(RuntimeError, match="original app error"):
            gen.throw(RuntimeError("original app error"))

    fake_session.rollback.assert_called_once()
    fake_session.close.assert_called_once()


def test_lease_heartbeat_retries_on_transient_db_error_without_marking_lost() -> None:
    calls = {"n": 0}
    recovered = threading.Event()

    def _flaky_renew(_job: ClaimedJob) -> bool:
        calls["n"] += 1
        if calls["n"] == 1:
            raise OperationalError("UPDATE", {}, Exception("connection dropped"))
        recovered.set()
        return True

    job = ClaimedJob(
        id=uuid4(),
        job_type=BackgroundJobType.UNKNOWN_EXECUTION_RECONCILIATION,
        dedup_key="recon:test",
        execution_id=uuid4(),
        action_request_id=uuid4(),
        recovery_decision_id=None,
        claimed_by="worker-1",
        claim_generation=1,
        attempt_count=1,
        max_attempts=3,
        scheduled_at=datetime.now(UTC),
    )
    hb = LeaseHeartbeat(job=job, renew_fn=_flaky_renew, interval_seconds=0.05)
    hb.start()
    try:
        assert recovered.wait(timeout=3.0)
        assert hb.lease_lost is False
        assert calls["n"] >= 2
    finally:
        hb.stop()


def test_ambiguous_commit_during_execution_phase3_never_retries_or_marks_failed() -> None:
    """If Phase 3 commit drops after adapter.execute(), ExecutionService raises 500."""
    agent_id = uuid4()
    action_id = uuid4()

    action = MagicMock()
    action.id = action_id
    action.agent_id = agent_id
    action.action_type = "mock.safe"
    action.status = "APPROVED"
    action.requested_payload = {"x": 1}
    action.context = {}
    action.correlation_id = "corr_ambig_commit"

    locked_exec = MagicMock()
    locked_exec.id = uuid4()
    locked_exec.status = ExecutionState.EXECUTING.value
    locked_exec.external_reference = None

    locked_attempt = MagicMock()
    locked_attempt.id = uuid4()
    locked_attempt.attempt_number = 1
    locked_attempt.status = ExecutionAttemptStatus.STARTED.value

    repo = MagicMock()
    repo.get_action_for_update.return_value = action
    repo.lock_action_for_update.return_value = action
    repo.get_execution_by_action_for_agent.return_value = None
    repo.lock_latest_approval_for_update.return_value = None
    repo.lock_execution_for_update.return_value = locked_exec
    repo.lock_attempt_for_update.return_value = locked_attempt
    repo.get_latest_approved_approval.return_value = MagicMock(id=uuid4())

    adapter = MagicMock()
    adapter.name = "mock"
    adapter.is_in_process_mock = True
    adapter.execute.return_value = AdapterResult(
        outcome=AdapterOutcome.SUCCEEDED,
        external_reference="ref_123",
        result_summary={"ok": True},
    )

    registry = MagicMock()
    registry.get.return_value = adapter

    session = MagicMock()
    # Phase 1 commit succeeds; Phase 3 commit throws OperationalError (ambiguous commit!).
    session.commit.side_effect = [None, OperationalError("COMMIT", {}, Exception("lost ack"))]

    service = ExecutionService(
        execution_repo=repo,
        audit_repo=MagicMock(),
        adapter_registry=registry,
        settings=_settings(execution_isolation_enabled=False),
    )

    from app.core.exceptions import InternalServerError

    agent = MagicMock()
    agent.id = agent_id

    with pytest.raises(InternalServerError):
        service.execute_action(session, agent=agent, action_id=action_id)

    # Adapter was invoked EXACTLY ONCE (zero blind retry) and status was NOT marked FAILED.
    adapter.execute.assert_called_once()
    assert locked_exec.status != ExecutionState.FAILED.value
    assert session.rollback.call_count == 1
