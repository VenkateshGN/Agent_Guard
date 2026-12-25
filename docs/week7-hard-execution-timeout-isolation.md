# Week 7 — Step 7C: Hard Execution Timeout Isolation

## 1. Existing Execution Architecture

AgentGuard executes external actions via a three-phase controller (`app/modules/execution/service.py`) and retry path (`app/modules/recovery/service.py`):
1. **Phase 1 (short DB TX):** Lock `ActionRequest` → create `Execution` (`EXECUTING`) + `ExecutionAttempt` (`STARTED`) + audit event → commit.
2. **Phase 2 (zero DB locks/TX):** Invoke the registered `ExecutionAdapter.execute(command)`.
3. **Phase 3 (short DB TX):** Re-lock canonically → finalize attempt/execution/action states + audit event → commit.

Previously, Phase 2 ran synchronously inside the calling thread and relied solely on cooperative adapter timeouts.

## 2. Subprocess Isolation Architecture

New module: `app/modules/execution/isolation/`

| File | Responsibility |
| --- | --- |
| `exceptions.py` | Typed isolation exceptions (`IsolationError`, `ProtocolValidationError`, `SubprocessTimeoutError`, `SubprocessExecutionError`). |
| `protocol.py` | Strict JSON-only protocol `v1.0` with Pydantic v2 DTOs (`extra="forbid"`), bounded sizes, finite JSON validation, and zero pickle deserialization. |
| `worker.py` | Import-safe child entry point (`python -m app.modules.execution.isolation.worker`) with zero DB imports; looks up adapters strictly by registered name in `DEFAULT_ADAPTER_REGISTRY`. |
| `runner.py` | Cross-platform `SubprocessExecutionRunner` enforcing hard wall-clock deadlines, minimal env allowlist, graceful → forced termination, pipe closure, and safe telemetry logging. |

## 3. Parent & Child Responsibilities

- **Parent process:** Owns all database transactions, canonical lock ordering, `Execution`/`ExecutionAttempt`/`AuditEvent` persistence, deadline enforcement, process cleanup, and outcome mapping.
- **Child subprocess:** Receives one validated JSON request on `stdin`, invokes one registered adapter method synchronously, returns one validated JSON response on `stdout`, and exits. Cannot import or write AgentGuard database tables.

## 4. Process Communication Protocol (`v1.0`)

- Explicit `protocol_version: "1.0"`.
- Allowed `operation` allowlist: `{"execute"}`.
- Validated `adapter_name`, `action_type`, `correlation_id`, `attempt_number >= 1`, `0 < timeout_seconds <= 120`.
- Bounded `max_request_bytes` and `max_response_bytes` (default `131072` bytes each).
- Strict UTF-8 JSON (`allow_nan=False`), nesting depth ≤ `16`, string keys only; **no pickle or arbitrary Python object deserialization**.
- Unknown fields (`extra="forbid"`), bad versions, or malformed payloads fail closed to `UNKNOWN`.

## 5. Timeout Lifecycle & Termination

1. Parent resolves trusted deadline via `settings.resolve_execution_timeout(adapter.name)` (never from untrusted action payloads).
2. Parent launches isolated worker subprocess in its own process group (`CREATE_NEW_PROCESS_GROUP` on Windows; `start_new_session=True` on POSIX).
3. Parent calls `proc.communicate(input=encoded_req, timeout=deadline)`.
4. On `subprocess.TimeoutExpired`:
   - Requests graceful termination (`CTRL_BREAK_EVENT` / `terminate()` on Windows; `SIGTERM` on POSIX process group).
   - Waits `execution_grace_terminate_seconds` (default `2.0s`).
   - If still running, forcefully kills the process tree (`taskkill /PID <pid> /T /F` on Windows; `SIGKILL` on POSIX process group).
   - Closes all pipes and calls `proc.wait()` to prevent zombie/orphan processes.
5. Maps timeout strictly to `AdapterOutcome.TIMEOUT` → `Execution.status = UNKNOWN`.

## 6. Minimal Environment Allowlist

Inherited OS/Python keys (`BASE_ENV_ALLOWLIST`): `PATH`, `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT`, `TEMP`, `TMP`, `TMPDIR`, `USERPROFILE`, `HOME`, `LANG`, `LC_ALL`, `PYTHONUTF8`, `PYTHONIOENCODING`, `PYTHONPATH`.

Defense-in-depth `FORBIDDEN_ENV_VARS` (blocked even if passed in `extra_env_allowlist`): `DATABASE_URL`, `POSTGRES_PASSWORD`, `POSTGRES_USER`, `REDIS_URL`, `API_KEY_PEPPER`, `REVIEWER_API_KEY`, `OIDC_CLIENT_SECRET`, `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL`, `SECRET_KEY`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`.

Explicit IPC env settings passed to child: `PYTHONUTF8=1`, `AG_IPC_MAX_REQUEST_BYTES`, `AG_IPC_MAX_RESPONSE_BYTES`.

## 7. Outcome Mapping & Reconciliation Compatibility

| Scenario | Attempt Status | Execution Status | Action Status |
| --- | --- | --- | --- |
| Adapter returns `SUCCEEDED` | `SUCCEEDED` | `SUCCEEDED` | `COMPLETED` |
| Adapter returns confirmed `FAILED` | `FAILED` | `FAILED` | `FAILED` |
| Hard deadline exceeded | `TIMEOUT` | `UNKNOWN` | `EXECUTING` |
| Subprocess forcibly terminated | `TIMEOUT` / `UNKNOWN` | `UNKNOWN` | `EXECUTING` |
| Communication failure / crash / malformed response | `UNKNOWN` | `UNKNOWN` | `EXECUTING` |

A local subprocess timeout or kill **never** cancels or disproves an already-transmitted provider request. The original `Execution.id` and `executions.idempotency_key` are preserved untouched so `FailureDiagnosisService` (`POTENTIALLY_EXECUTED`) and `ReconciliationService` resolve safely without duplicate side effects.

## 8. Adapter Compatibility

- Existing `AdapterCapabilities` flags remain unchanged and are never upgraded by isolation.
- `MockExecutionAdapter` and `FaultInjectingAdapter` mark `is_in_process_mock = True` so parent-process in-memory test ledgers/barriers keep working identically.
- Real external adapters omit `is_in_process_mock` and are **automatically isolated in a subprocess by default** (`execution_isolation_enabled = True`).

## 9. Windows Compatibility

Verified on Windows Python 3.12 using `subprocess.Popen` (spawn-safe, no `fork`), `CREATE_NEW_PROCESS_GROUP`, `CTRL_BREAK_EVENT` graceful signal with `terminate()` fallback, and `taskkill /PID <pid> /T /F` forced tree termination.

## 10. Configuration Options

| Variable | Default | Bounds |
| --- | --- | --- |
| `EXECUTION_TIMEOUT_SECONDS` | `10.0` | `> 0 .. 120` |
| `EXECUTION_ISOLATION_ENABLED` | `true` | bool |
| `EXECUTION_GRACE_TERMINATE_SECONDS` | `2.0` | `0.1 .. 30` |
| `EXECUTION_IPC_MAX_REQUEST_BYTES` | `131072` | `1024 .. 1048576` |
| `EXECUTION_IPC_MAX_RESPONSE_BYTES` | `131072` | `1024 .. 1048576` |
| `EXECUTION_ADAPTER_TIMEOUT_OVERRIDES` | `{}` | values `0.05 .. 120` |

## 11. Known Limitations

- Spawning a fresh Python interpreter per external execution incurs ~50–150 ms startup overhead on Windows; a pre-warmed isolated worker pool can be added later if high throughput is needed.
- `proc.communicate()` buffers stdout in memory before `decode_response()` checks `max_response_bytes` on the parent side (the child worker already rejects oversized responses before writing).
- Real external adapters (Stripe test sandbox) begin in **Step 7D**.
