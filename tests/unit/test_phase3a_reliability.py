"""Unit regression tests for Week 9 Step 9C Phase 3A (Worker, IPC & Recovery Reliability)."""

from __future__ import annotations

import json
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from app.core.enums import BackgroundJobType
from app.modules.diagnosis.service import FailureDiagnosisService
from app.modules.execution.adapters.base import (
    AdapterCapabilities,
    AdapterOutcome,
    AdapterResult,
    ExecutionCommand,
    ReconciliationOutcome,
)
from app.modules.execution.adapters.stripe_refund import StripeRefundTestAdapter
from app.modules.execution.isolation import protocol as ipc_protocol
from app.modules.execution.isolation.exceptions import ProtocolValidationError
from app.modules.execution.isolation.protocol import (
    SubprocessExecutionRequest,
    SubprocessExecutionResponse,
    encode_request,
    encode_response,
)
from app.modules.execution.isolation.runner import SubprocessExecutionRunner
from app.modules.execution.reconciliation import _invoke_adapter_reconcile
from app.modules.gateway import schemas as gateway_schemas
from app.workers.health import WorkerMetrics
from app.workers.job_claim import BackgroundJobRepository
from app.workers.job_handlers import HandlerResult, WorkerJobHandlers
from app.workers.job_processor import JobProcessor
from app.workers.lease import ClaimedJob, LeaseHeartbeat


def _base_settings(**overrides) -> Settings:
    defaults = {
        "_env_file": None,
        "database_url": SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        "api_key_pepper": SecretStr("p" * 40),
        "execution_timeout_seconds": 10.0,
        "stale_attempt_grace_seconds": 30.0,
        "worker_lease_duration_seconds": 30.0,
        "worker_lease_renewal_interval_seconds": 5.0,
        "worker_max_job_lifetime_seconds": 60.0,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _sample_command(**overrides) -> ExecutionCommand:
    defaults = {
        "execution_id": uuid4(),
        "attempt_id": uuid4(),
        "attempt_number": 1,
        "action_id": uuid4(),
        "agent_id": uuid4(),
        "agent_environment": "development",
        "action_type": "payment.refund",
        "payload": {"amount": 500, "currency": "USD"},
        "context": {"source": "phase3a-unit"},
        "idempotency_key": f"ag_exec_{uuid4().hex}",
        "correlation_id": "corr_phase3a_unit_1",
        "timeout_seconds": 5.0,
    }
    defaults.update(overrides)
    return ExecutionCommand(**defaults)


def _claimed_job(**overrides) -> ClaimedJob:
    defaults = {
        "id": uuid4(),
        "job_type": BackgroundJobType.WAIT_RECOVERY,
        "dedup_key": f"wait:{uuid4().hex}",
        "execution_id": uuid4(),
        "action_request_id": uuid4(),
        "recovery_decision_id": uuid4(),
        "claimed_by": "worker-unit-1",
        "claim_generation": 1,
        "attempt_count": 1,
        "max_attempts": 3,
        "scheduled_at": datetime.now(UTC) + timedelta(seconds=60),
    }
    defaults.update(overrides)
    return ClaimedJob(**defaults)


def _nested_dict(depth: int) -> dict[str, object]:
    """Build a dict nested exactly ``depth`` levels deep (depth=1 -> {'a': 'leaf'})."""
    node: object = "leaf"
    for _ in range(depth):
        node = {"a": node}
    assert isinstance(node, dict)
    return node


# ---------------------------------------------------------------------------
# M-10.1: IPC serialization, depth parity, and request byte-limit validator
# ---------------------------------------------------------------------------


def test_ipc_max_json_depth_matches_gateway_and_enforces_exact_boundary() -> None:
    assert ipc_protocol.MAX_JSON_DEPTH == gateway_schemas.MAX_JSON_DEPTH == 32

    # Depth 32 (root dict is depth 0; 32 nested levels have leaf checked at depth=32) succeeds.
    req_ok = SubprocessExecutionRequest.from_command(
        adapter_name="mock-adapter",
        command=_sample_command(payload=_nested_dict(32)),
    )
    encoded = encode_request(req_ok, max_bytes=131_072)
    assert encoded

    # Depth 33 (leaf checked at depth=33 > 32) is rejected.
    with pytest.raises(ProtocolValidationError, match="nesting depth"):
        SubprocessExecutionRequest.from_command(
            adapter_name="mock-adapter",
            command=_sample_command(payload=_nested_dict(33)),
        )


def test_ipc_compact_utf8_encoding_avoids_ascii_expansion_and_rejects_oversize() -> None:
    # 20_000 'é' characters = 40_000 UTF-8 bytes, but ~120_000 bytes if ensure_ascii=True escaped.
    unicode_payload = {"note": "é" * 20_000}
    unicode_context = {"meta": "ü" * 5_000}
    req = SubprocessExecutionRequest.from_command(
        adapter_name="mock-adapter",
        command=_sample_command(payload=unicode_payload, context=unicode_context),
    )
    raw = encode_request(req, max_bytes=131_072)
    text = raw.decode("utf-8")
    assert "é" in text
    assert "\\u00e9" not in text
    assert ": " not in text
    assert len(raw) < 60_000

    # Response also uses compact UTF-8 encoding.
    resp = SubprocessExecutionResponse.from_adapter_result(
        AdapterResult(
            outcome=AdapterOutcome.SUCCEEDED,
            result_summary={"label": "café"},
            response_metadata={"region": "Zürich"},
        )
    )
    raw_resp = encode_response(resp, max_bytes=131_072)
    assert "café" in raw_resp.decode("utf-8")
    assert ": " not in raw_resp.decode("utf-8")

    # Genuinely oversized payloads are still strictly rejected.
    with pytest.raises(ProtocolValidationError, match="maximum allowed size"):
        encode_request(req, max_bytes=len(raw) - 1)
    with pytest.raises(ProtocolValidationError, match="maximum allowed size"):
        encode_response(resp, max_bytes=len(raw_resp) - 1)
    # Confirm JSON round-trip stays valid.
    assert json.loads(text)["payload"]["note"] == "é" * 20_000


def test_settings_reject_ipc_request_buffer_smaller_than_payload_plus_context_plus_overhead() -> (
    None
):
    # Default 65_536 + 16_384 + 4_096 = 86_016 bytes.
    ok = _base_settings(execution_ipc_max_request_bytes=86_016)
    assert ok.execution_ipc_max_request_bytes == 86_016

    with pytest.raises(ValidationError, match="EXECUTION_IPC_MAX_REQUEST_BYTES"):
        _base_settings(execution_ipc_max_request_bytes=86_015)

    with pytest.raises(ValidationError, match="EXECUTION_IPC_MAX_REQUEST_BYTES"):
        _base_settings(
            action_payload_max_bytes=100_000,
            action_context_max_bytes=40_000,
            execution_ipc_max_request_bytes=131_072,
        )


# ---------------------------------------------------------------------------
# M-10.2: Adapter-specific timeout resolution in DiagnosisService
# ---------------------------------------------------------------------------


def test_diagnosis_stale_after_seconds_uses_adapter_override() -> None:
    settings = _base_settings(
        execution_timeout_seconds=10.0,
        stale_attempt_grace_seconds=30.0,
        execution_adapter_timeout_overrides={"slow-adapter": 90.0, "fast-adapter": 2.0},
    )
    svc = FailureDiagnosisService(settings=settings)
    assert svc._stale_after_seconds("slow-adapter") == 120.0
    assert svc._stale_after_seconds("fast-adapter") == 32.0
    assert svc._stale_after_seconds("unknown-adapter") == 40.0
    assert svc._stale_after_seconds(None) == 40.0


# ---------------------------------------------------------------------------
# M-10.3: Subprocess cleanup on BaseException / KeyboardInterrupt
# ---------------------------------------------------------------------------


def test_subprocess_runner_terminates_and_reaps_child_on_keyboard_interrupt() -> None:
    hang_code = "import sys, time; sys.stdin.buffer.read(); time.sleep(60)"
    runner = SubprocessExecutionRunner(
        grace_terminate_seconds=0.3,
        worker_command=(sys.executable, "-c", hang_code),
    )
    cmd = _sample_command(timeout_seconds=30.0)
    captured_procs: list = []
    real_popen = __import__("subprocess").Popen

    def _spy_popen(*args, **kwargs):
        p = real_popen(*args, **kwargs)
        captured_procs.append(p)
        return p

    call_count = 0

    def _interrupt_sleep(_seconds: float) -> None:
        nonlocal call_count
        call_count += 1
        if call_count >= 1:
            raise KeyboardInterrupt("simulated interrupt during poll")

    with (
        patch("app.modules.execution.isolation.runner.subprocess.Popen", side_effect=_spy_popen),
        patch("app.modules.execution.isolation.runner.time.sleep", side_effect=_interrupt_sleep),
        pytest.raises(KeyboardInterrupt, match="simulated interrupt"),
    ):
        runner.run(adapter_name="mock-adapter", command=cmd, deadline_seconds=30.0)

    worker_procs = [p for p in captured_procs if p.args and p.args[0] == sys.executable]
    assert len(worker_procs) == 1
    proc = worker_procs[0]
    assert proc.poll() is not None, "Child subprocess must be terminated and reaped on interrupt"


def test_subprocess_runner_cleans_up_child_if_base_exception_occurs_before_poll_loop() -> None:
    hang_code = "import sys, time; sys.stdin.buffer.read(); time.sleep(60)"
    runner = SubprocessExecutionRunner(
        grace_terminate_seconds=0.3,
        worker_command=(sys.executable, "-c", hang_code),
    )
    cmd = _sample_command(timeout_seconds=30.0)
    captured_procs: list = []
    real_popen = __import__("subprocess").Popen

    def _spy_popen(*args, **kwargs):
        p = real_popen(*args, **kwargs)
        captured_procs.append(p)
        return p

    with (
        patch("app.modules.execution.isolation.runner.subprocess.Popen", side_effect=_spy_popen),
        patch(
            "app.modules.execution.isolation.runner._BoundedPipeReader.start",
            side_effect=KeyboardInterrupt("interrupt during reader startup"),
        ),
        pytest.raises(KeyboardInterrupt, match="reader startup"),
    ):
        runner.run(adapter_name="mock-adapter", command=cmd, deadline_seconds=30.0)

    worker_procs = [p for p in captured_procs if p.args and p.args[0] == sys.executable]
    assert len(worker_procs) == 1
    assert worker_procs[0].poll() is not None


# ---------------------------------------------------------------------------
# M-10.5: Reconciliation timeout forwarding & bounded LeaseHeartbeat
# ---------------------------------------------------------------------------


def test_stripe_adapter_reconcile_forwards_timeout_seconds() -> None:
    observed_timeouts: list[httpx.Timeout] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.url.path == "/v1/refunds/re_phase3a_123"
        timeout_ext = request.extensions.get("timeout")
        if timeout_ext is not None:
            observed_timeouts.append(httpx.Timeout(**timeout_ext))
        return httpx.Response(
            200,
            json={"id": "re_phase3a_123", "object": "refund", "status": "succeeded"},
        )

    fake_key = "sk_" + "test_" + "phase3aReconcileTimeoutKey0001"
    adapter = StripeRefundTestAdapter(
        api_key=fake_key,
        api_base_url="http://127.0.0.1:9",
        connect_timeout_seconds=3.0,
        read_timeout_seconds=8.0,
        request_timeout_seconds=10.0,
        transport=httpx.MockTransport(_handler),
    )

    outcome = adapter.reconcile(
        idempotency_key="ag_exec_timeout",
        external_reference="re_phase3a_123",
        timeout_seconds=1.5,
    )
    assert outcome is ReconciliationOutcome.SUCCEEDED
    assert len(observed_timeouts) == 1
    assert observed_timeouts[0].read == 1.5
    assert observed_timeouts[0].connect == 1.5


def test_invoke_adapter_reconcile_supports_legacy_and_timeout_aware_adapters() -> None:
    class _LegacyAdapter:
        name = "legacy"
        capabilities = AdapterCapabilities(supports_outcome_lookup=True)

        def reconcile(
            self,
            *,
            idempotency_key: str,
            external_reference: str | None,
        ) -> ReconciliationOutcome:
            assert idempotency_key == "k1"
            assert external_reference == "ref1"
            return ReconciliationOutcome.SUCCEEDED

    class _ModernAdapter:
        name = "modern"
        capabilities = AdapterCapabilities(supports_outcome_lookup=True)

        def __init__(self) -> None:
            self.seen_timeout: float | None = None

        def reconcile(
            self,
            *,
            idempotency_key: str,  # noqa: ARG002
            external_reference: str | None,  # noqa: ARG002
            timeout_seconds: float | None = None,
        ) -> ReconciliationOutcome:
            self.seen_timeout = timeout_seconds
            return ReconciliationOutcome.INDETERMINATE

    assert (
        _invoke_adapter_reconcile(
            _LegacyAdapter(),
            idempotency_key="k1",
            external_reference="ref1",
            timeout_seconds=4.5,
        )
        is ReconciliationOutcome.SUCCEEDED
    )

    modern = _ModernAdapter()
    assert (
        _invoke_adapter_reconcile(
            modern,
            idempotency_key="k2",
            external_reference="ref2",
            timeout_seconds=4.5,
        )
        is ReconciliationOutcome.INDETERMINATE
    )
    assert modern.seen_timeout == 4.5


def test_lease_heartbeat_stops_renewing_and_sets_lease_lost_at_max_lifetime() -> None:
    renew_calls = 0

    def _renew(_job: ClaimedJob) -> bool:
        nonlocal renew_calls
        renew_calls += 1
        return True

    hb = LeaseHeartbeat(
        job=_claimed_job(),
        renew_fn=_renew,
        interval_seconds=0.05,
        max_lifetime_seconds=0.18,
    )
    hb.start()
    time.sleep(0.35)
    hb.stop()

    assert hb.lease_lost is True
    calls_at_expiry = renew_calls
    assert calls_at_expiry >= 1
    time.sleep(0.15)
    assert renew_calls == calls_at_expiry


def test_worker_max_job_lifetime_validation() -> None:
    with pytest.raises(ValidationError, match="WORKER_MAX_JOB_LIFETIME_SECONDS"):
        _base_settings(
            worker_lease_duration_seconds=60.0,
            worker_lease_renewal_interval_seconds=20.0,
            worker_max_job_lifetime_seconds=20.0,
        )


def test_job_processor_refuses_completion_after_heartbeat_max_lifetime() -> None:
    session_factory = MagicMock()
    session_factory.return_value.__enter__.return_value = MagicMock()
    session_factory.return_value.__exit__.return_value = False

    job_repo = MagicMock(spec=BackgroundJobRepository)
    job_repo.renew_lease.return_value = True
    job_repo.complete_job.return_value = True
    handlers = MagicMock(spec=WorkerJobHandlers)
    started = threading.Event()

    def _slow_handler(_s, _j) -> HandlerResult:
        started.set()
        time.sleep(0.35)
        return HandlerResult()

    handlers.get_handler.return_value = _slow_handler
    # Construct settings bypassing minimum validator solely for fast unit timing.
    settings = _base_settings().model_copy(
        update={
            "worker_lease_renewal_interval_seconds": 0.05,
            "worker_max_job_lifetime_seconds": 0.12,
        }
    )
    proc = JobProcessor(
        settings=settings,
        session_factory=session_factory,
        job_repo=job_repo,
        audit_repo=MagicMock(),
        handlers=handlers,
        metrics=WorkerMetrics(),
    )
    outcome = proc.process(_claimed_job())
    assert started.is_set()
    assert outcome == "lease_lost"
    assert job_repo.complete_job.call_count == 0


# ---------------------------------------------------------------------------
# M-10.6: WAIT_RECOVERY deferral uses defer_job, not retry_job
# ---------------------------------------------------------------------------


def test_job_processor_calls_defer_job_for_early_wait_recovery() -> None:
    session_factory = MagicMock()
    session_factory.return_value.__enter__.return_value = MagicMock()
    session_factory.return_value.__exit__.return_value = False

    job_repo = MagicMock(spec=BackgroundJobRepository)
    job_repo.renew_lease.return_value = True
    job_repo.defer_job.return_value = True
    job_repo.retry_job.return_value = True

    handlers = MagicMock(spec=WorkerJobHandlers)
    handlers.get_handler.return_value = lambda _s, _j: HandlerResult(
        status="deferred",
        retry_after_seconds=12.5,
    )
    proc = JobProcessor(
        settings=_base_settings(),
        session_factory=session_factory,
        job_repo=job_repo,
        audit_repo=MagicMock(),
        handlers=handlers,
        metrics=WorkerMetrics(),
    )

    assert proc.process(_claimed_job()) == "deferred"
    assert job_repo.defer_job.call_count == 1
    assert job_repo.retry_job.call_count == 0
    kwargs = job_repo.defer_job.call_args.kwargs
    assert kwargs["delay_seconds"] == 12.5
    assert kwargs["error_code"] == "DEFERRED_SCHEDULE"
