"""Unit tests for Week 7 Step 7F worker state machine, backoff, config, safety, and lifecycle."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.core.enums import BackgroundJobStatus, BackgroundJobType
from app.workers import (
    BackgroundJobRepository,
    CancelJobSignal,
    ClaimedJob,
    InvalidJobTransitionError,
    JobProcessor,
    PermanentJobError,
    TransientJobError,
    WorkerMetrics,
    WorkerRunner,
    compute_retry_delay_seconds,
    extract_wait_schedule_at,
    sanitize_error_code,
    sanitize_error_summary,
    validate_job_transition,
)
from app.workers.job_handlers import HandlerResult, WorkerJobHandlers


def _settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "worker_enabled": True,
        "worker_poll_interval_seconds": 0.1,
        "worker_lease_duration_seconds": 10.0,
        "worker_lease_renewal_interval_seconds": 2.0,
        "worker_backoff_base_seconds": 1.0,
        "worker_backoff_max_seconds": 16.0,
        "worker_max_job_attempts": 3,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _claimed_job(
    *,
    job_type: BackgroundJobType = BackgroundJobType.STALE_EXECUTION_SCAN,
    attempt_count: int = 1,
    max_attempts: int = 3,
    claim_generation: int = 1,
) -> ClaimedJob:
    now = datetime.now(UTC)
    return ClaimedJob(
        id=uuid4(),
        job_type=job_type,
        dedup_key="test:dedup",
        execution_id=uuid4(),
        action_request_id=uuid4(),
        recovery_decision_id=None,
        claimed_by="worker-test-1",
        claim_generation=claim_generation,
        attempt_count=attempt_count,
        max_attempts=max_attempts,
        scheduled_at=now,
    )


def test_job_state_machine_allows_valid_and_rejects_invalid_transitions() -> None:
    validate_job_transition(BackgroundJobStatus.PENDING, BackgroundJobStatus.RUNNING)
    validate_job_transition(BackgroundJobStatus.PENDING, BackgroundJobStatus.CANCELLED)
    validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.COMPLETED)
    validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.RETRY_WAIT)
    validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.DEAD_LETTERED)
    validate_job_transition(BackgroundJobStatus.RUNNING, BackgroundJobStatus.PENDING)
    validate_job_transition(BackgroundJobStatus.RETRY_WAIT, BackgroundJobStatus.RUNNING)

    for src, dst in [
        (BackgroundJobStatus.PENDING, BackgroundJobStatus.COMPLETED),
        (BackgroundJobStatus.PENDING, BackgroundJobStatus.DEAD_LETTERED),
        (BackgroundJobStatus.COMPLETED, BackgroundJobStatus.RUNNING),
        (BackgroundJobStatus.COMPLETED, BackgroundJobStatus.PENDING),
        (BackgroundJobStatus.DEAD_LETTERED, BackgroundJobStatus.RUNNING),
        (BackgroundJobStatus.DEAD_LETTERED, BackgroundJobStatus.PENDING),
        (BackgroundJobStatus.CANCELLED, BackgroundJobStatus.RUNNING),
    ]:
        with pytest.raises(InvalidJobTransitionError):
            validate_job_transition(src, dst)


def test_exponential_backoff_and_jitter_bounds() -> None:
    rng = random.Random(42)
    d1 = compute_retry_delay_seconds(attempt=1, base_seconds=2.0, max_seconds=10.0, rng=rng)
    d2 = compute_retry_delay_seconds(attempt=2, base_seconds=2.0, max_seconds=10.0, rng=rng)
    d5 = compute_retry_delay_seconds(attempt=5, base_seconds=2.0, max_seconds=10.0, rng=rng)
    assert 2.0 <= d1 <= 2.4
    assert 4.0 <= d2 <= 4.8
    assert 10.0 <= d5 <= 12.0

    with pytest.raises(ValueError):
        compute_retry_delay_seconds(attempt=0, base_seconds=2.0, max_seconds=10.0)


def test_error_sanitization_redacts_secrets_and_bounds_length() -> None:
    api_key = "ag_" + "dev_" + "123456789." + ("X" * 24)
    stripe_key = "sk_" + "test_" + "51ExampleSecretKeyValue"
    raw = (
        f"Failed with Bearer {api_key} and {stripe_key} "
        "url=postgresql+psycopg://user:secret@localhost:5433/db " + ("Z" * 700)
    )
    sanitized = sanitize_error_summary(raw)
    assert api_key not in sanitized
    assert stripe_key not in sanitized
    assert "secret@localhost" not in sanitized
    assert len(sanitized) <= 512
    assert sanitize_error_code("bad error: code!") == "BAD_ERROR_CODE_"


def test_worker_config_validation() -> None:
    with pytest.raises(ValidationError):
        _settings(worker_lease_renewal_interval_seconds=10.0, worker_lease_duration_seconds=10.0)
    with pytest.raises(ValidationError):
        _settings(worker_backoff_base_seconds=10.0, worker_backoff_max_seconds=5.0)
    cfg = _settings()
    assert cfg.worker_enabled is True


def test_extract_wait_schedule_at() -> None:
    ts = (datetime.now(UTC) + timedelta(minutes=5)).replace(microsecond=0)
    assert extract_wait_schedule_at({"next_attempt_at": ts.isoformat()}) == ts
    assert extract_wait_schedule_at({"wait_until": ts.isoformat()}) == ts
    assert extract_wait_schedule_at({"earliest_retry_at": ts.isoformat()}) == ts
    assert extract_wait_schedule_at({}) is None
    assert extract_wait_schedule_at("not-a-dict") is None


def test_job_processor_retry_dead_letter_permanent_cancel_and_stale_owner() -> None:
    session_factory = MagicMock()
    session_ctx = MagicMock()
    session_factory.return_value.__enter__.return_value = session_ctx
    session_factory.return_value.__exit__.return_value = False

    job_repo = MagicMock(spec=BackgroundJobRepository)
    job_repo.renew_lease.return_value = True
    job_repo.complete_job.return_value = True
    job_repo.retry_job.return_value = True
    job_repo.dead_letter_job.return_value = True
    job_repo.cancel_job.return_value = True

    audit_repo = MagicMock()
    handlers = MagicMock(spec=WorkerJobHandlers)
    metrics = WorkerMetrics()
    proc = JobProcessor(
        settings=_settings(),
        session_factory=session_factory,
        job_repo=job_repo,
        audit_repo=audit_repo,
        handlers=handlers,
        metrics=metrics,
    )

    # 1. Transient failure before max_attempts -> RETRY_WAIT.
    handlers.get_handler.return_value = lambda _s, _j: (_ for _ in ()).throw(
        TransientJobError("NET_TIMEOUT", "temporary timeout")
    )
    assert proc.process(_claimed_job(attempt_count=1, max_attempts=3)) == "retried"
    assert job_repo.retry_job.call_count == 1
    assert job_repo.dead_letter_job.call_count == 0

    # 2. Transient failure at max_attempts -> DEAD_LETTERED.
    assert proc.process(_claimed_job(attempt_count=3, max_attempts=3)) == "dead_lettered"
    assert job_repo.dead_letter_job.call_count == 1

    # 3. Permanent error immediately dead-letters on attempt 1.
    job_repo.dead_letter_job.reset_mock()
    handlers.get_handler.return_value = lambda _s, _j: (_ for _ in ()).throw(
        PermanentJobError("BAD_CONFIG", "invalid adapter config")
    )
    assert proc.process(_claimed_job(attempt_count=1, max_attempts=5)) == "dead_lettered"
    assert job_repo.dead_letter_job.call_count == 1

    # 4. Cancel signal transitions cleanly to CANCELLED.
    handlers.get_handler.return_value = lambda _s, _j: (_ for _ in ()).throw(
        CancelJobSignal("ALREADY_RESOLVED", "Execution resolved")
    )
    assert proc.process(_claimed_job(attempt_count=1, max_attempts=3)) == "cancelled"
    assert job_repo.cancel_job.call_count == 1

    # 5. Stale owner rejection when complete_job returns False.
    handlers.get_handler.return_value = lambda _s, _j: HandlerResult(status="ok")
    job_repo.complete_job.return_value = False
    assert proc.process(_claimed_job(attempt_count=1, max_attempts=3)) == "stale_owner"
    assert metrics.snapshot()["stale_owner_rejections"] == 1


def test_worker_runner_disabled_and_db_outage_recovery() -> None:
    session_factory = MagicMock()
    disabled_runner = WorkerRunner(
        settings=_settings(worker_enabled=False),
        session_factory=session_factory,
    )
    disabled_runner.run_forever()
    assert disabled_runner.health.snapshot()["status"] == "disabled"

    # Transient DB outage backs off cleanly without crashing, then recovers on next cycle.
    calls = {"n": 0}
    scheduler = MagicMock()

    def _flaky_schedule(_session):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OperationalError("SELECT 1", {}, Exception("db unavailable"))
        return {}

    scheduler.schedule_due_jobs.side_effect = _flaky_schedule
    job_repo = MagicMock(spec=BackgroundJobRepository)
    job_repo.claim_due_jobs.return_value = []
    session_ctx = MagicMock()
    session_factory.return_value.__enter__.return_value = session_ctx
    session_factory.return_value.__exit__.return_value = False

    runner = WorkerRunner(
        settings=_settings(worker_poll_interval_seconds=0.1),
        session_factory=session_factory,
        job_repo=job_repo,
        scheduler=scheduler,
    )
    runner.run_forever(max_cycles=2)
    assert calls["n"] == 2
    assert runner.health.snapshot()["status"] == "stopped"


def test_signal_handler_requests_stop_without_logging_and_logs_later() -> None:
    import signal as signal_mod
    from unittest.mock import patch

    import app.workers.main as worker_main

    fake_runner = MagicMock(spec=WorkerRunner)
    fake_runner.worker_id = "worker-sig-test"
    recorded: list[int] = []
    handler = worker_main._make_shutdown_handler(fake_runner, recorded)

    with patch.object(worker_main.logger, "info") as mock_info:
        handler(signal_mod.SIGTERM, None)  # type: ignore[operator]
        mock_info.assert_not_called()
        assert recorded == [signal_mod.SIGTERM]
        fake_runner.request_stop.assert_called_once()

    # Verify main() registers the signal-safe handler and logs the signal in normal flow.
    captured_handlers: dict[int, object] = {}

    def _fake_register(sig, handler_fn):
        captured_handlers[sig] = handler_fn

    def _trigger_sig_then_return() -> None:
        handler_fn = captured_handlers[signal_mod.SIGTERM]
        handler_fn(signal_mod.SIGTERM, None)  # type: ignore[operator]

    fake_runner.run_forever.side_effect = _trigger_sig_then_return
    fake_runner.request_stop.reset_mock()

    with (
        patch.object(
            worker_main, "get_settings", return_value=_settings(worker_metrics_enabled=False)
        ),
        patch.object(worker_main, "configure_logging"),
        patch.object(worker_main, "configure_telemetry"),
        patch.object(worker_main, "get_session_factory", return_value=MagicMock()),
        patch.object(worker_main, "WorkerRunner", return_value=fake_runner),
        patch.object(worker_main, "shutdown_telemetry"),
        patch.object(worker_main, "reset_redis_client"),
        patch.object(worker_main, "dispose_engine"),
        patch.object(worker_main.signal, "signal", side_effect=_fake_register),
        patch.object(worker_main.logger, "info") as mock_info,
    ):
        assert worker_main.main() == 0

    fake_runner.request_stop.assert_called_once()
    assert any("Received shutdown signal" in str(call.args[0]) for call in mock_info.call_args_list)


def test_worker_runner_drains_in_flight_job_and_stops_claiming_on_stop() -> None:
    import threading

    job_started = threading.Event()
    allow_finish = threading.Event()
    completed_jobs: list[str] = []
    claim_calls = {"n": 0}

    session_factory = MagicMock()
    session_ctx = MagicMock()
    session_factory.return_value.__enter__.return_value = session_ctx
    session_factory.return_value.__exit__.return_value = False

    scheduler = MagicMock()
    scheduler.schedule_due_jobs.return_value = {}

    job = _claimed_job()
    job_repo = MagicMock(spec=BackgroundJobRepository)

    def _claim_once(*_args, **_kwargs):
        claim_calls["n"] += 1
        return [job] if claim_calls["n"] == 1 else []

    job_repo.claim_due_jobs.side_effect = _claim_once
    job_repo.get_status_counts.return_value = {}

    processor = MagicMock(spec=JobProcessor)

    def _slow_process(claimed: ClaimedJob) -> str:
        job_started.set()
        assert allow_finish.wait(timeout=5.0)
        completed_jobs.append(str(claimed.id))
        return "completed"

    processor.process.side_effect = _slow_process

    runner = WorkerRunner(
        settings=_settings(worker_poll_interval_seconds=0.1, worker_max_concurrency=2),
        session_factory=session_factory,
        job_repo=job_repo,
        scheduler=scheduler,
        processor=processor,
    )

    loop_thread = threading.Thread(target=runner.run_forever, daemon=True)
    loop_thread.start()
    assert job_started.wait(timeout=5.0)

    # Request stop while the job is actively in flight.
    runner.request_stop()
    # Runner must wait for the in-flight job rather than exiting immediately.
    loop_thread.join(timeout=0.3)
    assert loop_thread.is_alive()

    # Release the in-flight job and verify clean drain with no additional claims.
    allow_finish.set()
    loop_thread.join(timeout=5.0)
    assert not loop_thread.is_alive()
    assert completed_jobs == [str(job.id)]
    assert claim_calls["n"] == 1
    assert runner.health.snapshot()["status"] == "stopped"
