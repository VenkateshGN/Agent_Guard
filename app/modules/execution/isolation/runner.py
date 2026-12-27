"""Cross-platform subprocess execution runner with hard timeout & bounded IPC output.

Security & reliability invariants:
- Uses isolated subprocess execution (NEVER ``ThreadPoolExecutor`` as timeout enforcement).
- Parent enforces strict stdout/stderr byte bounds independently of the child worker.
- Compatible with Windows (spawn + ``CREATE_NEW_PROCESS_GROUP`` + ``taskkill /T /F`` fallback)
  and POSIX (``start_new_session`` + ``SIGTERM`` -> ``SIGKILL`` on process group).
- Minimal environment allowlist: NEVER inherits DATABASE_URL, API_KEY_PEPPER, REVIEWER_API_KEY,
  OIDC secrets, USERPROFILE, HOME, arbitrary PYTHONPATH, or unrelated parent variables.
- Timeout, output overflow, forced termination, crash, malformed JSON, and missing response
  ALL map strictly to ``TIMEOUT`` / ``UNKNOWN`` (never ``FAILED``).
- Never logs credentials, raw payloads, internal idempotency keys, or unredacted stdout/stderr.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from app.core.logging import get_logger
from app.modules.execution.adapters.base import AdapterOutcome, AdapterResult, ExecutionCommand
from app.modules.execution.isolation.exceptions import ProtocolValidationError
from app.modules.execution.isolation.protocol import (
    SubprocessExecutionRequest,
    decode_response,
    encode_request,
)

logger = get_logger(__name__)

# Trusted repository root pinned explicitly as PYTHONPATH (never inherited from caller env).
_TRUSTED_APP_ROOT = str(Path(__file__).resolve().parents[4])
_DEFAULT_MAX_STDERR_BYTES = 16_384
_PIPE_READ_CHUNK_BYTES = 4_096

# Hardened minimal OS/Python runtime allowlist (no USERPROFILE, HOME, or arbitrary PYTHONPATH).
BASE_ENV_ALLOWLIST: frozenset[str] = frozenset(
    {
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "PYTHONUTF8",
        "PYTHONIOENCODING",
    }
)

# Defense-in-depth denylist — blocked even if accidentally passed in extra_env_allowlist
# or adapter_env.
FORBIDDEN_ENV_VARS: frozenset[str] = frozenset(
    {
        "DATABASE_URL",
        "POSTGRES_PASSWORD",
        "POSTGRES_USER",
        "REDIS_URL",
        "API_KEY_PEPPER",
        "REVIEWER_API_KEY",
        "OIDC_CLIENT_SECRET",
        "OIDC_ISSUER",
        "OIDC_AUDIENCE",
        "OIDC_JWKS_URL",
        "SECRET_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "USERPROFILE",
        "HOME",
        "PYTHONPATH",
    }
)


@dataclass(frozen=True, slots=True)
class IsolationTelemetry:
    """Safe operational metadata captured for one isolated subprocess execution."""

    pid: int | None
    deadline_seconds: float
    elapsed_ms: int
    exit_code: int | None
    termination_method: (
        str  # normal | graceful | forced | output_overflow | failed_to_start | rejected
    )
    outcome: AdapterOutcome


@dataclass(frozen=True, slots=True)
class IsolationOutcome:
    """Typed result paired with safe subprocess execution telemetry."""

    result: AdapterResult
    telemetry: IsolationTelemetry


def _is_forbidden_env_key(key: str) -> bool:
    upper = key.upper()
    return upper in FORBIDDEN_ENV_VARS or any(
        marker in upper
        for marker in ("PEPPER", "REVIEWER_KEY", "DATABASE_URL", "OIDC_CLIENT", "AWS_SECRET")
    )


def build_minimal_env(
    *,
    max_request_bytes: int,
    max_response_bytes: int,
    extra_env_allowlist: Sequence[str] = (),
    adapter_env: dict[str, str] | None = None,
    source_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Construct an explicit minimal hardened environment for one adapter worker subprocess."""
    parent_env = os.environ if source_env is None else source_env
    env: dict[str, str] = {}

    for key in BASE_ENV_ALLOWLIST:
        value = parent_env.get(key)
        if value is not None:
            env[key] = value

    for key in extra_env_allowlist:
        if _is_forbidden_env_key(key):
            continue
        value = parent_env.get(key)
        if value is not None:
            env[key] = value

    # Dedicated narrowly scoped adapter credential injection (never copied to IPC JSON or logs).
    if adapter_env:
        for key, value in adapter_env.items():
            if _is_forbidden_env_key(key):
                continue
            env[key] = value

    env["PYTHONPATH"] = _TRUSTED_APP_ROOT
    env["PYTHONUTF8"] = "1"
    env["AG_IPC_MAX_REQUEST_BYTES"] = str(max_request_bytes)
    env["AG_IPC_MAX_RESPONSE_BYTES"] = str(max_response_bytes)
    return env


def _spawn_kwargs() -> dict[str, object]:
    """Configure process-group isolation cross-platform (Windows spawn vs POSIX session)."""
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


def _request_graceful_terminate(proc: subprocess.Popen[bytes]) -> None:
    """Ask the isolated subprocess (and its group) to exit gracefully."""
    try:
        if os.name == "nt":
            break_event = getattr(signal, "CTRL_BREAK_EVENT", None)
            if break_event is not None:
                try:
                    proc.send_signal(break_event)
                    return
                except OSError:
                    pass
            proc.terminate()
        else:
            os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        pass


def _force_kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    """Forcefully terminate the subprocess and any child processes cross-platform."""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, OSError, subprocess.SubprocessError):
        pass
    with contextlib.suppress(OSError):
        if proc.poll() is None:
            proc.kill()


def _close_pipes_safely(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()


class _BoundedPipeReader:
    """Reads a subprocess pipe up to ``max_bytes`` without unbounded memory buffering."""

    def __init__(
        self,
        stream,
        *,
        max_bytes: int,
        overflow_event: threading.Event,
    ) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self._overflow_event = overflow_event
        self._buffer = bytearray()
        self.overflowed = False
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        if self._stream is None:
            return
        try:
            while True:
                chunk = self._stream.read(_PIPE_READ_CHUNK_BYTES)
                if not chunk:
                    break
                remaining = self._max_bytes - len(self._buffer)
                if len(chunk) > remaining:
                    self.overflowed = True
                    self._overflow_event.set()
                    break
                self._buffer.extend(chunk)
        except (OSError, ValueError):
            pass

    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def join(self, timeout: float) -> None:
        self._thread.join(timeout=timeout)

    def get_bytes(self) -> bytes:
        return bytes(self._buffer)


def _write_stdin_safely(stream, payload: bytes) -> None:
    if stream is None:
        return
    try:
        stream.write(payload)
        stream.flush()
    except (OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError):
            stream.close()


class SubprocessExecutionRunner:
    """Executes one adapter attempt inside a strictly bounded, isolated subprocess."""

    def __init__(
        self,
        *,
        grace_terminate_seconds: float = 2.0,
        max_request_bytes: int = 131_072,
        max_response_bytes: int = 131_072,
        max_stderr_bytes: int = _DEFAULT_MAX_STDERR_BYTES,
        extra_env_allowlist: Sequence[str] = (),
        worker_command: Sequence[str] | None = None,
    ) -> None:
        self._grace = grace_terminate_seconds
        self._max_req_bytes = max_request_bytes
        self._max_resp_bytes = max_response_bytes
        self._max_stderr_bytes = max_stderr_bytes
        self._extra_env = tuple(extra_env_allowlist)
        self._worker_command = (
            tuple(worker_command)
            if worker_command is not None
            else (sys.executable, "-m", "app.modules.execution.isolation.worker")
        )

    def _log_telemetry(
        self,
        *,
        adapter_name: str,
        command: ExecutionCommand,
        telemetry: IsolationTelemetry,
    ) -> None:
        logger.info(
            "Isolated adapter execution completed",
            extra={
                "execution_id": str(command.execution_id),
                "action_id": str(command.action_id),
                "correlation_id": command.correlation_id,
                "adapter_name": adapter_name,
                "subprocess_pid": telemetry.pid,
                "deadline_seconds": telemetry.deadline_seconds,
                "elapsed_ms": telemetry.elapsed_ms,
                "exit_code": telemetry.exit_code,
                "termination_method": telemetry.termination_method,
                "outcome": telemetry.outcome.value,
            },
        )

    def _terminate_and_reap(self, proc: subprocess.Popen[bytes], *, force_immediately: bool) -> str:
        if force_immediately:
            _force_kill_process_tree(proc)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5.0)
            return "output_overflow"

        _request_graceful_terminate(proc)
        try:
            proc.wait(timeout=self._grace)
            return "graceful"
        except subprocess.TimeoutExpired:
            _force_kill_process_tree(proc)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=5.0)
            return "forced"

    def run(
        self,
        *,
        adapter_name: str,
        command: ExecutionCommand,
        deadline_seconds: float | None = None,
        adapter_env: dict[str, str] | None = None,
    ) -> IsolationOutcome:
        """Invoke an adapter in a child subprocess enforcing hard deadline and output bounds."""
        deadline = float(
            deadline_seconds if deadline_seconds is not None else command.timeout_seconds
        )
        started = time.monotonic()

        try:
            ipc_request = SubprocessExecutionRequest.from_command(
                adapter_name=adapter_name,
                command=command,
            )
            encoded_req = encode_request(ipc_request, max_bytes=self._max_req_bytes)
        except ProtocolValidationError:
            telemetry = IsolationTelemetry(
                pid=None,
                deadline_seconds=deadline,
                elapsed_ms=int((time.monotonic() - started) * 1000),
                exit_code=None,
                termination_method="rejected",
                outcome=AdapterOutcome.UNKNOWN,
            )
            self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
            return IsolationOutcome(
                result=AdapterResult(
                    outcome=AdapterOutcome.UNKNOWN,
                    error_type="ProtocolValidationError",
                    error_message="Execution request failed IPC protocol validation.",
                ),
                telemetry=telemetry,
            )

        env = build_minimal_env(
            max_request_bytes=self._max_req_bytes,
            max_response_bytes=self._max_resp_bytes,
            extra_env_allowlist=self._extra_env,
            adapter_env=adapter_env,
        )

        try:
            proc = subprocess.Popen(
                list(self._worker_command),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                close_fds=True,
                **_spawn_kwargs(),
            )
        except OSError as exc:
            telemetry = IsolationTelemetry(
                pid=None,
                deadline_seconds=deadline,
                elapsed_ms=int((time.monotonic() - started) * 1000),
                exit_code=None,
                termination_method="failed_to_start",
                outcome=AdapterOutcome.UNKNOWN,
            )
            self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
            return IsolationOutcome(
                result=AdapterResult(
                    outcome=AdapterOutcome.UNKNOWN,
                    error_type=exc.__class__.__name__,
                    error_message="Failed to start isolated execution subprocess.",
                ),
                telemetry=telemetry,
            )

        stdout_reader: _BoundedPipeReader | None = None
        stderr_reader: _BoundedPipeReader | None = None
        writer_thread: threading.Thread | None = None
        try:
            overflow_event = threading.Event()
            stdout_reader = _BoundedPipeReader(
                proc.stdout,
                max_bytes=self._max_resp_bytes,
                overflow_event=overflow_event,
            )
            stderr_reader = _BoundedPipeReader(
                proc.stderr,
                max_bytes=self._max_stderr_bytes,
                overflow_event=overflow_event,
            )
            stdout_reader.start()
            stderr_reader.start()

            writer_thread = threading.Thread(
                target=_write_stdin_safely,
                args=(proc.stdin, encoded_req),
                daemon=True,
            )
            writer_thread.start()

            monotonic_deadline = started + deadline
            timed_out = False
            while proc.poll() is None:
                if overflow_event.is_set():
                    break
                remaining = monotonic_deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                time.sleep(min(0.02, remaining))

            if overflow_event.is_set():
                method = self._terminate_and_reap(proc, force_immediately=True)
                _close_pipes_safely(proc)
                stdout_reader.join(timeout=1.0)
                stderr_reader.join(timeout=1.0)
                writer_thread.join(timeout=1.0)
                telemetry = IsolationTelemetry(
                    pid=proc.pid,
                    deadline_seconds=deadline,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    exit_code=proc.returncode,
                    termination_method=method,
                    outcome=AdapterOutcome.UNKNOWN,
                )
                self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
                return IsolationOutcome(
                    result=AdapterResult(
                        outcome=AdapterOutcome.UNKNOWN,
                        error_type="OversizedSubprocessOutput",
                        error_message=(
                            "Isolated subprocess exceeded output bounds and was terminated; "
                            "outcome is UNKNOWN pending reconciliation."
                        ),
                    ),
                    telemetry=telemetry,
                )

            if timed_out:
                method = self._terminate_and_reap(proc, force_immediately=False)
                _close_pipes_safely(proc)
                stdout_reader.join(timeout=1.0)
                stderr_reader.join(timeout=1.0)
                writer_thread.join(timeout=1.0)
                telemetry = IsolationTelemetry(
                    pid=proc.pid,
                    deadline_seconds=deadline,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    exit_code=proc.returncode,
                    termination_method=method,
                    outcome=AdapterOutcome.TIMEOUT,
                )
                self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
                return IsolationOutcome(
                    result=AdapterResult(
                        outcome=AdapterOutcome.TIMEOUT,
                        error_type="HardExecutionTimeout",
                        error_message=(
                            "Execution subprocess exceeded hard deadline and was terminated; "
                            "outcome is UNKNOWN pending reconciliation."
                        ),
                    ),
                    telemetry=telemetry,
                )

            # Process exited normally within deadline — drain remaining bounded pipe data.
            stdout_reader.join(timeout=2.0)
            stderr_reader.join(timeout=2.0)
            writer_thread.join(timeout=1.0)

            if stdout_reader.overflowed or stderr_reader.overflowed:
                telemetry = IsolationTelemetry(
                    pid=proc.pid,
                    deadline_seconds=deadline,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    exit_code=proc.returncode,
                    termination_method="output_overflow",
                    outcome=AdapterOutcome.UNKNOWN,
                )
                self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
                return IsolationOutcome(
                    result=AdapterResult(
                        outcome=AdapterOutcome.UNKNOWN,
                        error_type="OversizedSubprocessOutput",
                        error_message="Isolated subprocess output exceeded allowed byte limits.",
                    ),
                    telemetry=telemetry,
                )

            exit_code = proc.returncode
            if exit_code != 0:
                telemetry = IsolationTelemetry(
                    pid=proc.pid,
                    deadline_seconds=deadline,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    exit_code=exit_code,
                    termination_method="normal",
                    outcome=AdapterOutcome.UNKNOWN,
                )
                self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
                return IsolationOutcome(
                    result=AdapterResult(
                        outcome=AdapterOutcome.UNKNOWN,
                        error_type="SubprocessUnexpectedExit",
                        error_message=(
                            "Isolated execution subprocess exited unexpectedly; outcome is UNKNOWN."
                        ),
                    ),
                    telemetry=telemetry,
                )

            try:
                response = decode_response(
                    stdout_reader.get_bytes(),
                    max_bytes=self._max_resp_bytes,
                )
            except ProtocolValidationError:
                telemetry = IsolationTelemetry(
                    pid=proc.pid,
                    deadline_seconds=deadline,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    exit_code=exit_code,
                    termination_method="normal",
                    outcome=AdapterOutcome.UNKNOWN,
                )
                self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
                return IsolationOutcome(
                    result=AdapterResult(
                        outcome=AdapterOutcome.UNKNOWN,
                        error_type="MalformedSubprocessResponse",
                        error_message=(
                            "Isolated execution subprocess returned a malformed response; "
                            "outcome is UNKNOWN."
                        ),
                    ),
                    telemetry=telemetry,
                )

            adapter_result = response.to_adapter_result()
            telemetry = IsolationTelemetry(
                pid=proc.pid,
                deadline_seconds=deadline,
                elapsed_ms=int((time.monotonic() - started) * 1000),
                exit_code=exit_code,
                termination_method="normal",
                outcome=adapter_result.outcome,
            )
            self._log_telemetry(adapter_name=adapter_name, command=command, telemetry=telemetry)
            return IsolationOutcome(result=adapter_result, telemetry=telemetry)
        finally:
            if proc.poll() is None:
                with contextlib.suppress(Exception):
                    self._terminate_and_reap(proc, force_immediately=True)
            _close_pipes_safely(proc)
            for thread in (stdout_reader, stderr_reader, writer_thread):
                if thread is not None and thread.is_alive():
                    with contextlib.suppress(Exception):
                        thread.join(timeout=1.0)
