"""Unit, Windows-subprocess, and security tests for Week 7 Step 7C timeout isolation."""

from __future__ import annotations

import json
import sys
import time
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from app.modules.execution.adapters.base import AdapterOutcome, ExecutionCommand
from app.modules.execution.isolation import (
    BASE_ENV_ALLOWLIST,
    FORBIDDEN_ENV_VARS,
    PROTOCOL_VERSION,
    ProtocolValidationError,
    SubprocessExecutionRequest,
    SubprocessExecutionResponse,
    SubprocessExecutionRunner,
    build_minimal_env,
    decode_request,
    decode_response,
    encode_request,
    encode_response,
)


def _sample_command(**overrides) -> ExecutionCommand:
    defaults = {
        "execution_id": uuid4(),
        "attempt_id": uuid4(),
        "attempt_number": 1,
        "action_id": uuid4(),
        "agent_id": uuid4(),
        "agent_environment": "development",
        "action_type": "payment.refund",
        "payload": {"amount": 25, "currency": "USD"},
        "context": {"source": "unit-test"},
        "idempotency_key": f"ag_exec_{uuid4().hex}",
        "correlation_id": "corr_iso_unit_1",
        "timeout_seconds": 5.0,
    }
    defaults.update(overrides)
    return ExecutionCommand(**defaults)


def test_real_worker_normal_execution_against_mock_adapter() -> None:
    runner = SubprocessExecutionRunner()
    cmd = _sample_command(timeout_seconds=10.0)
    outcome = runner.run(adapter_name="mock-adapter", command=cmd, deadline_seconds=10.0)

    assert outcome.result.outcome is AdapterOutcome.SUCCEEDED
    assert outcome.result.external_reference is not None
    assert outcome.telemetry.termination_method == "normal"
    assert outcome.telemetry.exit_code == 0
    assert outcome.telemetry.pid is not None


def test_real_worker_unregistered_adapter_fails_safe_to_unknown() -> None:
    runner = SubprocessExecutionRunner()
    cmd = _sample_command(timeout_seconds=10.0)
    outcome = runner.run(adapter_name="nonexistent-adapter", command=cmd, deadline_seconds=10.0)

    assert outcome.result.outcome is AdapterOutcome.UNKNOWN
    assert outcome.result.error_type == "AdapterNotRegistered"


def test_hard_timeout_terminates_hanging_subprocess_and_maps_to_timeout() -> None:
    hang_code = "import sys, time; sys.stdin.buffer.read(); time.sleep(60)"
    runner = SubprocessExecutionRunner(
        grace_terminate_seconds=0.3,
        worker_command=(sys.executable, "-c", hang_code),
    )
    cmd = _sample_command(timeout_seconds=0.4)
    started = time.monotonic()
    outcome = runner.run(adapter_name="mock-adapter", command=cmd, deadline_seconds=0.4)
    elapsed = time.monotonic() - started

    assert elapsed < 10.0
    assert outcome.result.outcome is AdapterOutcome.TIMEOUT
    assert outcome.result.error_type == "HardExecutionTimeout"
    assert outcome.telemetry.termination_method in ("graceful", "forced")
    assert outcome.telemetry.exit_code is not None
    assert outcome.telemetry.pid is not None


def test_graceful_ignore_triggers_forced_termination() -> None:
    # Ignores SIGBREAK/SIGTERM so runner must escalate to forced kill.
    stubborn_code = (
        "import signal, sys, time; "
        "sig = getattr(signal, 'SIGBREAK', signal.SIGTERM); "
        "signal.signal(sig, lambda *a: None); "
        "signal.signal(signal.SIGTERM, lambda *a: None); "
        "sys.stdin.buffer.read(); "
        "time.sleep(60)"
    )
    runner = SubprocessExecutionRunner(
        grace_terminate_seconds=0.3,
        worker_command=(sys.executable, "-c", stubborn_code),
    )
    cmd = _sample_command(timeout_seconds=0.4)
    outcome = runner.run(adapter_name="mock-adapter", command=cmd, deadline_seconds=0.4)

    assert outcome.result.outcome is AdapterOutcome.TIMEOUT
    assert outcome.telemetry.termination_method == "forced"
    assert outcome.telemetry.exit_code is not None


def test_malformed_response_and_unexpected_exit_map_to_unknown() -> None:
    bad_json_runner = SubprocessExecutionRunner(
        worker_command=(sys.executable, "-c", "import sys; sys.stdin.read(); print('not-json')"),
    )
    r_bad = bad_json_runner.run(
        adapter_name="mock-adapter",
        command=_sample_command(),
        deadline_seconds=5.0,
    )
    assert r_bad.result.outcome is AdapterOutcome.UNKNOWN
    assert r_bad.result.error_type == "MalformedSubprocessResponse"

    crash_runner = SubprocessExecutionRunner(
        worker_command=(sys.executable, "-c", "import sys; sys.stdin.read(); sys.exit(42)"),
    )
    r_crash = crash_runner.run(
        adapter_name="mock-adapter",
        command=_sample_command(),
        deadline_seconds=5.0,
    )
    assert r_crash.result.outcome is AdapterOutcome.UNKNOWN
    assert r_crash.result.error_type == "SubprocessUnexpectedExit"
    assert r_crash.telemetry.exit_code == 42

    empty_runner = SubprocessExecutionRunner(
        worker_command=(sys.executable, "-c", "import sys; sys.stdin.read()"),
    )
    r_empty = empty_runner.run(
        adapter_name="mock-adapter",
        command=_sample_command(),
        deadline_seconds=5.0,
    )
    assert r_empty.result.outcome is AdapterOutcome.UNKNOWN
    assert r_empty.result.error_type == "MalformedSubprocessResponse"


def test_minimal_env_excludes_parent_secrets_even_in_live_child() -> None:
    fake_source = {
        "PATH": "/usr/bin",
        "SYSTEMROOT": "C:\\Windows",
        "DATABASE_URL": "postgresql+psycopg://secret_user:secret_pass@localhost/db",
        "API_KEY_PEPPER": "super-secret-pepper-value",
        "REVIEWER_API_KEY": "super-secret-reviewer-key",
        "OIDC_CLIENT_SECRET": "super-secret-oidc",
        "CUSTOM_APP_SECRET": "should-never-pass",
        "ALLOWED_ADAPTER_FLAG": "yes",
    }
    env = build_minimal_env(
        max_request_bytes=4096,
        max_response_bytes=4096,
        extra_env_allowlist=("ALLOWED_ADAPTER_FLAG", "API_KEY_PEPPER", "DATABASE_URL"),
        source_env=fake_source,
    )
    assert env["PATH"] == "/usr/bin"
    assert env["ALLOWED_ADAPTER_FLAG"] == "yes"
    for forbidden in FORBIDDEN_ENV_VARS:
        if forbidden == "PYTHONPATH":
            continue  # Explicitly pinned to trusted app root, never inherited from parent.
        assert forbidden not in env
    assert "PYTHONPATH" in env
    assert env["PYTHONPATH"] != fake_source.get("PYTHONPATH")
    assert "CUSTOM_APP_SECRET" not in env
    assert "PATH" in BASE_ENV_ALLOWLIST

    # Verify via actual spawned child subprocess that secrets are absent from child os.environ.
    probe_code = (
        "import json, os, sys; sys.stdin.read(); "
        "leaked = [k for k in ('DATABASE_URL','API_KEY_PEPPER','REVIEWER_API_KEY',"
        "'OIDC_CLIENT_SECRET') if k in os.environ]; "
        "out = {'protocol_version':'1.0','outcome':'SUCCEEDED',"
        "'result_summary':{'leaked':leaked}}; "
        "sys.stdout.write(json.dumps(out))"
    )
    runner = SubprocessExecutionRunner(worker_command=(sys.executable, "-c", probe_code))
    res = runner.run(adapter_name="mock-adapter", command=_sample_command(), deadline_seconds=5.0)
    assert res.result.outcome is AdapterOutcome.SUCCEEDED
    assert res.result.result_summary == {"leaked": []}


def test_protocol_rejects_bad_version_adapter_operation_size_and_non_json() -> None:
    cmd = _sample_command()
    req = SubprocessExecutionRequest.from_command(adapter_name="mock-adapter", command=cmd)
    encoded = encode_request(req, max_bytes=4096)
    assert decode_request(encoded, max_bytes=4096).protocol_version == PROTOCOL_VERSION

    # Oversized request & response.
    with pytest.raises(ProtocolValidationError):
        encode_request(req, max_bytes=50)
    resp = SubprocessExecutionResponse(protocol_version="1.0", outcome=AdapterOutcome.SUCCEEDED)
    with pytest.raises(ProtocolValidationError):
        encode_response(resp, max_bytes=10)
    with pytest.raises(ProtocolValidationError):
        decode_response(b'{"protocol_version":"1.0","outcome":"SUCCEEDED"}' + b" ", max_bytes=10)

    # Bad protocol version.
    bad_ver = json.loads(encoded.decode("utf-8"))
    bad_ver["protocol_version"] = "99.0"
    with pytest.raises(ProtocolValidationError):
        decode_request(json.dumps(bad_ver).encode("utf-8"), max_bytes=4096)

    # Bad adapter name / operation.
    with pytest.raises(ProtocolValidationError):
        SubprocessExecutionRequest.from_command(adapter_name="bad adapter/name", command=cmd)
    with pytest.raises(ProtocolValidationError):
        SubprocessExecutionRequest.from_command(
            adapter_name="mock-adapter",
            command=cmd,
            operation="drop_database",
        )

    # Arbitrary Python object rejected (JSON-only protocol; no pickle).
    with pytest.raises(ProtocolValidationError):
        SubprocessExecutionRequest.from_command(
            adapter_name="mock-adapter",
            command=_sample_command(payload={"bad": object()}),
        )

    # Extra unknown field forbidden.
    bad_extra = json.loads(encoded.decode("utf-8"))
    bad_extra["injected_field"] = True
    with pytest.raises(ProtocolValidationError):
        decode_request(json.dumps(bad_extra).encode("utf-8"), max_bytes=4096)

    # Non-JSON pickle-like bytes rejected cleanly.
    with pytest.raises(ProtocolValidationError):
        decode_response(b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00", max_bytes=4096)


def test_settings_validates_timeout_overrides_and_ignores_payload_timeout() -> None:
    s = Settings(
        _env_file=None,
        database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
        api_key_pepper=SecretStr("p" * 40),
        execution_timeout_seconds=10.0,
        execution_adapter_timeout_overrides={"stripe-refund": 4.5},
    )
    assert s.resolve_execution_timeout("stripe-refund") == 4.5
    assert s.resolve_execution_timeout("mock-adapter") == 10.0

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
            api_key_pepper=SecretStr("p" * 40),
            execution_adapter_timeout_overrides={"bad": 999.0},
        )
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            database_url=SecretStr("postgresql+psycopg://user:pass@localhost:5433/agentguard"),
            api_key_pepper=SecretStr("p" * 40),
            execution_adapter_timeout_overrides={"bad": True},  # type: ignore[dict-item]
        )


def test_parent_enforces_stdout_and_stderr_output_bounds() -> None:
    """Continuous stdout/stderr flood must be killed immediately without unbounded buffering."""
    stdout_flood = (
        "import sys; sys.stdin.read(); sys.stdout.write('A' * 1000000); sys.stdout.flush()"
    )
    runner = SubprocessExecutionRunner(
        max_response_bytes=4096,
        worker_command=(sys.executable, "-c", stdout_flood),
    )
    res_out = runner.run(
        adapter_name="mock-adapter",
        command=_sample_command(),
        deadline_seconds=5.0,
    )
    assert res_out.result.outcome is AdapterOutcome.UNKNOWN
    assert res_out.result.error_type == "OversizedSubprocessOutput"
    assert res_out.telemetry.termination_method == "output_overflow"

    stderr_flood = (
        "import sys; sys.stdin.read(); sys.stderr.write('E' * 200000); sys.stderr.flush()"
    )
    runner_err = SubprocessExecutionRunner(
        max_stderr_bytes=2048,
        worker_command=(sys.executable, "-c", stderr_flood),
    )
    res_err = runner_err.run(
        adapter_name="mock-adapter",
        command=_sample_command(),
        deadline_seconds=5.0,
    )
    assert res_err.result.outcome is AdapterOutcome.UNKNOWN
    assert res_err.result.error_type == "OversizedSubprocessOutput"
    assert res_err.telemetry.termination_method == "output_overflow"


def test_hardened_env_excludes_userprofile_home_and_untrusted_pythonpath() -> None:
    env = build_minimal_env(
        max_request_bytes=4096,
        max_response_bytes=4096,
        adapter_env={"STRIPE_TEST_API_KEY": "sk_test_narrow", "DATABASE_URL": "blocked"},
        source_env={
            "PATH": "/usr/bin",
            "USERPROFILE": "C:\\Users\\alice",
            "HOME": "/home/alice",
            "PYTHONPATH": "/untrusted/evil/path",
        },
    )
    assert "USERPROFILE" not in env
    assert "HOME" not in env
    assert "DATABASE_URL" not in env
    assert env["PYTHONPATH"] != "/untrusted/evil/path"
    assert env["STRIPE_TEST_API_KEY"] == "sk_test_narrow"
