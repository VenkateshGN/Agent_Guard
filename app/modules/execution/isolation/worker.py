"""Import-safe isolated worker entry point for external ExecutionAdapter execution.

Run via: ``python -m app.modules.execution.isolation.worker``

Strict invariants:
- Zero AgentGuard database imports — child process cannot mutate AgentGuard DB state.
- Strict JSON stdin/stdout protocol v1.0 (no pickle or arbitrary deserialization).
- Looks up adapters strictly by registered name in ``DEFAULT_ADAPTER_REGISTRY``.
- Never prints payloads, credentials, or internal idempotency keys to stdout/stderr.
"""

from __future__ import annotations

import os
import sys

from app.modules.execution.adapters.base import AdapterOutcome, AdapterResult
from app.modules.execution.adapters.registry import DEFAULT_ADAPTER_REGISTRY
from app.modules.execution.adapters.stripe_refund import (
    DEFAULT_MAX_REFUND_AMOUNT_MINOR,
    DEFAULT_STRIPE_API_BASE_URL,
    STRIPE_ADAPTER_NAME,
    StripeRefundTestAdapter,
)
from app.modules.execution.isolation.exceptions import ProtocolValidationError
from app.modules.execution.isolation.protocol import (
    PROTOCOL_VERSION,
    SubprocessExecutionResponse,
    decode_request,
    encode_response,
)

_DEFAULT_MAX_BYTES = 131_072


def _read_bounded_stdin(max_bytes: int) -> bytes:
    """Read up to ``max_bytes + 1`` bytes from stdin so oversized inputs fail fast."""
    return sys.stdin.buffer.read(max_bytes + 1)


def _write_response(response: SubprocessExecutionResponse, *, max_bytes: int) -> int:
    try:
        encoded = encode_response(response, max_bytes=max_bytes)
    except ProtocolValidationError:
        fallback = SubprocessExecutionResponse(
            protocol_version=PROTOCOL_VERSION,
            outcome=AdapterOutcome.UNKNOWN,
            error_type="OversizedAdapterResponse",
            error_message="Adapter response exceeded protocol size limits; outcome is UNKNOWN.",
        )
        encoded = encode_response(fallback, max_bytes=max_bytes)
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()
    return 0


def _resolve_adapter(adapter_name: str):
    """Resolve registered adapter inside worker using narrow per-adapter env only."""
    if adapter_name == STRIPE_ADAPTER_NAME:
        api_key = os.environ.get("STRIPE_TEST_API_KEY")
        if not api_key:
            return None
        try:
            return StripeRefundTestAdapter(
                api_key=api_key,
                api_base_url=os.environ.get("STRIPE_API_BASE_URL", DEFAULT_STRIPE_API_BASE_URL),
                connect_timeout_seconds=float(
                    os.environ.get("STRIPE_CONNECT_TIMEOUT_SECONDS", "3.0")
                ),
                read_timeout_seconds=float(os.environ.get("STRIPE_READ_TIMEOUT_SECONDS", "8.0")),
                request_timeout_seconds=float(
                    os.environ.get("STRIPE_REQUEST_TIMEOUT_SECONDS", "10.0")
                ),
                max_refund_amount_minor=int(
                    os.environ.get(
                        "STRIPE_MAX_REFUND_AMOUNT_MINOR",
                        str(DEFAULT_MAX_REFUND_AMOUNT_MINOR),
                    )
                ),
            )
        except ValueError:
            return None
    return DEFAULT_ADAPTER_REGISTRY.get_by_name(adapter_name)


def main() -> int:
    """Execute one validated protocol request from stdin and write one JSON response."""
    raw_max_req = os.environ.get("AG_IPC_MAX_REQUEST_BYTES", str(_DEFAULT_MAX_BYTES))
    raw_max_resp = os.environ.get("AG_IPC_MAX_RESPONSE_BYTES", str(_DEFAULT_MAX_BYTES))
    try:
        max_req_bytes = max(1024, min(1_048_576, int(raw_max_req)))
        max_resp_bytes = max(1024, min(1_048_576, int(raw_max_resp)))
    except ValueError:
        max_req_bytes = _DEFAULT_MAX_BYTES
        max_resp_bytes = _DEFAULT_MAX_BYTES

    raw_req = _read_bounded_stdin(max_req_bytes)
    try:
        request = decode_request(raw_req, max_bytes=max_req_bytes)
    except ProtocolValidationError:
        return _write_response(
            SubprocessExecutionResponse(
                protocol_version=PROTOCOL_VERSION,
                outcome=AdapterOutcome.UNKNOWN,
                error_type="ProtocolValidationError",
                error_message="Invalid execution IPC request.",
            ),
            max_bytes=max_resp_bytes,
        )

    adapter = _resolve_adapter(request.adapter_name)
    if adapter is None or not adapter.supports(request.action_type):
        return _write_response(
            SubprocessExecutionResponse(
                protocol_version=PROTOCOL_VERSION,
                outcome=AdapterOutcome.UNKNOWN,
                error_type="AdapterNotRegistered",
                error_message="Requested adapter is not registered for this action type.",
            ),
            max_bytes=max_resp_bytes,
        )

    command = request.to_command()
    try:
        adapter_result = adapter.execute(command)
    except TimeoutError:
        adapter_result = AdapterResult(
            outcome=AdapterOutcome.TIMEOUT,
            error_type="TimeoutError",
            error_message="Execution adapter timed out; outcome is UNKNOWN.",
        )
    except Exception as exc:  # noqa: BLE001 — fail safe to UNKNOWN without leaking details
        adapter_result = AdapterResult(
            outcome=AdapterOutcome.UNKNOWN,
            error_type=exc.__class__.__name__,
            error_message="Unexpected adapter error in isolated worker; outcome is UNKNOWN.",
        )

    if not isinstance(adapter_result, AdapterResult) or not isinstance(
        adapter_result.outcome, AdapterOutcome
    ):
        adapter_result = AdapterResult(
            outcome=AdapterOutcome.UNKNOWN,
            error_type="MalformedAdapterResult",
            error_message="Adapter returned malformed result inside isolated worker.",
        )

    return _write_response(
        SubprocessExecutionResponse.from_adapter_result(adapter_result),
        max_bytes=max_resp_bytes,
    )


if __name__ == "__main__":
    raise SystemExit(main())
