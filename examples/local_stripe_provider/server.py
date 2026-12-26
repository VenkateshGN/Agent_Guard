"""Deterministic loopback-only Stripe-compatible HTTP test provider (Week 8 Step 8C).

Supports ``StripeRefundTestAdapter``'s exact HTTP contract without external network access:
- ``POST /v1/refunds`` (form-urlencoded, Test Mode Bearer auth, Idempotency-Key deduplication)
- ``GET /v1/refunds/{refund_id}`` (lookup & outcome verification; never proves absence)
- ``GET /_demo/state``, ``POST /_demo/mode``, ``POST /_demo/refunds/{id}/settle``,
  ``POST /_demo/reset`` (test/demo-only introspection & fault control)

Security invariants:
- Binds strictly to ``127.0.0.1`` (never exposes on public interfaces).
- Rejects ``sk_live_`` / ``rk_live_`` credentials fail-closed with 401.
- Never stores or returns caller Authorization headers or API keys in state snapshots.
- Zero real payment operations; deterministic refund IDs (``re_demo_000001``, ...).
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Literal
from urllib.parse import parse_qs, urlparse

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9110

ProviderMode = Literal[
    "succeed",
    "pending",
    "hang_after_create",
    "disconnect_after_create",
    "error_400",
    "error_500",
]

_VALID_MODES: frozenset[str] = frozenset(
    {
        "succeed",
        "pending",
        "hang_after_create",
        "disconnect_after_create",
        "error_400",
        "error_500",
    }
)
_VALID_REFUND_STATUSES: frozenset[str] = frozenset({"succeeded", "pending", "failed", "canceled"})


@dataclass(frozen=True, slots=True)
class ProviderStateSnapshot:
    """Safe, credential-free snapshot of the local test provider's state."""

    mode: str
    hang_seconds: float
    lookup_unavailable: bool
    side_effect_count: int
    post_request_count: int
    lookup_count: int
    refund_ids: tuple[str, ...]
    refunds: dict[str, dict[str, Any]]
    idempotency_keys_seen: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "hang_seconds": self.hang_seconds,
            "lookup_unavailable": self.lookup_unavailable,
            "side_effect_count": self.side_effect_count,
            "post_request_count": self.post_request_count,
            "lookup_count": self.lookup_count,
            "refund_ids": list(self.refund_ids),
            "refunds": dict(self.refunds),
            "idempotency_keys_seen": list(self.idempotency_keys_seen),
        }


class _ProviderStore:
    """Thread-safe in-memory ledger with deterministic ID generation & fault controls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._shutdown_event = threading.Event()
        self.mode: ProviderMode = "succeed"
        self.hang_seconds: float = 5.0
        self.lookup_unavailable: bool = False
        self.side_effect_count: int = 0
        self.post_request_count: int = 0
        self.lookup_count: int = 0
        self._seq: int = 0
        self._refunds_by_id: dict[str, dict[str, Any]] = {}
        self._refund_id_by_idem_key: dict[str, str] = {}

    def signal_shutdown(self) -> None:
        self._shutdown_event.set()

    def reset(self) -> None:
        with self._lock:
            self.mode = "succeed"
            self.hang_seconds = 5.0
            self.lookup_unavailable = False
            self.side_effect_count = 0
            self.post_request_count = 0
            self.lookup_count = 0
            self._seq = 0
            self._refunds_by_id.clear()
            self._refund_id_by_idem_key.clear()

    def set_mode(
        self,
        mode: ProviderMode,
        *,
        hang_seconds: float | None = None,
        lookup_unavailable: bool | None = None,
    ) -> None:
        if mode not in _VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode!r}")
        with self._lock:
            self.mode = mode
            if hang_seconds is not None:
                if not (0.05 <= hang_seconds <= 60.0):
                    raise ValueError("hang_seconds must be between 0.05 and 60.0.")
                self.hang_seconds = float(hang_seconds)
            if lookup_unavailable is not None:
                self.lookup_unavailable = bool(lookup_unavailable)

    def settle_refund(self, refund_id: str, *, status: str = "succeeded") -> dict[str, Any] | None:
        if status not in _VALID_REFUND_STATUSES:
            raise ValueError(f"Invalid refund status: {status!r}")
        with self._lock:
            refund = self._refunds_by_id.get(refund_id)
            if refund is None:
                return None
            refund["status"] = status
            return dict(refund)

    def create_refund(
        self,
        *,
        idempotency_key: str | None,
        form_data: dict[str, list[str]],
    ) -> tuple[str, dict[str, Any] | None, float]:
        """Record a refund deterministically and return ``(disposition, refund, hang_seconds)``."""
        with self._lock:
            self.post_request_count += 1
            active_mode = self.mode
            active_hang = self.hang_seconds

            if active_mode == "error_400":
                return "error_400", None, 0.0
            if active_mode == "error_500":
                return "error_500", None, 0.0

            if idempotency_key and idempotency_key in self._refund_id_by_idem_key:
                existing_id = self._refund_id_by_idem_key[idempotency_key]
                return "ok", dict(self._refunds_by_id[existing_id]), 0.0

            self._seq += 1
            self.side_effect_count += 1
            refund_id = f"re_demo_{self._seq:06d}"

            amount_raw = form_data.get("amount", [None])[0]
            try:
                amount = int(amount_raw) if amount_raw is not None else 0
            except ValueError:
                amount = 0

            metadata: dict[str, str] = {}
            for key, values in form_data.items():
                if key.startswith("metadata[") and key.endswith("]") and values:
                    metadata[key[9:-1]] = values[0]

            status = "pending" if active_mode == "pending" else "succeeded"
            refund: dict[str, Any] = {
                "id": refund_id,
                "object": "refund",
                "amount": amount,
                "currency": "usd",
                "status": status,
                "payment_intent": form_data.get("payment_intent", [None])[0],
                "charge": form_data.get("charge", [None])[0],
                "reason": form_data.get("reason", [None])[0],
                "metadata": metadata,
            }
            self._refunds_by_id[refund_id] = refund
            if idempotency_key:
                self._refund_id_by_idem_key[idempotency_key] = refund_id

            if active_mode == "hang_after_create":
                return "hang", dict(refund), active_hang
            if active_mode == "disconnect_after_create":
                return "disconnect", dict(refund), 0.0
            return "ok", dict(refund), 0.0

    def lookup_refund(self, refund_id: str) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self.lookup_count += 1
            if self.lookup_unavailable:
                return 503, {"error": {"type": "api_error", "message": "Temporary outage."}}
            refund = self._refunds_by_id.get(refund_id)
            if refund is None:
                return 404, {
                    "error": {
                        "type": "invalid_request_error",
                        "message": "No such refund.",
                    }
                }
            return 200, dict(refund)

    def wait_or_shutdown(self, seconds: float) -> None:
        self._shutdown_event.wait(timeout=seconds)

    def snapshot(self) -> ProviderStateSnapshot:
        with self._lock:
            return ProviderStateSnapshot(
                mode=self.mode,
                hang_seconds=self.hang_seconds,
                lookup_unavailable=self.lookup_unavailable,
                side_effect_count=self.side_effect_count,
                post_request_count=self.post_request_count,
                lookup_count=self.lookup_count,
                refund_ids=tuple(self._refunds_by_id.keys()),
                refunds={k: dict(v) for k, v in self._refunds_by_id.items()},
                idempotency_keys_seen=tuple(self._refund_id_by_idem_key.keys()),
            )


def _is_valid_test_auth(auth_header: str | None) -> bool:
    if not auth_header:
        return False
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    token = parts[1].strip()
    if token.startswith(("sk_live_", "rk_live_")):
        return False
    return token.startswith(("sk_test_", "rk_test_")) and len(token) >= 16


def _make_handler(store: _ProviderStore) -> type[BaseHTTPRequestHandler]:
    class _StripeTestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stderr request logs to avoid noisy test output or header leakage.
            return

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

        def _read_body(self) -> bytes:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = max(0, min(131_072, int(length_raw)))
            except ValueError:
                length = 0
            return self.rfile.read(length) if length else b""

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/_demo/state":
                self._send_json(HTTPStatus.OK, store.snapshot().to_dict())
                return
            if path.startswith("/v1/refunds/"):
                if not _is_valid_test_auth(self.headers.get("Authorization")):
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": {"type": "authentication_error", "message": "Invalid test key."}},
                    )
                    return
                refund_id = path.removeprefix("/v1/refunds/")
                status_code, payload = store.lookup_refund(refund_id)
                self._send_json(status_code, payload)
                return
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": {"type": "invalid_request_error", "message": "Not found."}},
            )

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            body = self._read_body()

            if path == "/_demo/reset":
                store.reset()
                self._send_json(HTTPStatus.OK, {"status": "reset"})
                return
            if path == "/_demo/mode":
                try:
                    data = json.loads(body.decode("utf-8")) if body else {}
                    store.set_mode(
                        data["mode"],
                        hang_seconds=data.get("hang_seconds"),
                        lookup_unavailable=data.get("lookup_unavailable"),
                    )
                except (KeyError, ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, store.snapshot().to_dict())
                return
            if path.startswith("/_demo/refunds/") and path.endswith("/settle"):
                refund_id = path.removeprefix("/_demo/refunds/").removesuffix("/settle")
                try:
                    data = json.loads(body.decode("utf-8")) if body else {}
                    updated = store.settle_refund(refund_id, status=data.get("status", "succeeded"))
                except (ValueError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                if updated is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Refund not found."})
                    return
                self._send_json(HTTPStatus.OK, updated)
                return

            if path == "/v1/refunds":
                if not _is_valid_test_auth(self.headers.get("Authorization")):
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": {"type": "authentication_error", "message": "Invalid test key."}},
                    )
                    return
                form = parse_qs(body.decode("utf-8"), keep_blank_values=False)
                idem_key = self.headers.get("Idempotency-Key")
                disposition, refund, hang_seconds = store.create_refund(
                    idempotency_key=idem_key,
                    form_data=form,
                )
                if disposition == "error_400":
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "error": {
                                "type": "invalid_request_error",
                                "message": "Simulated pre-execution rejection.",
                            }
                        },
                    )
                    return
                if disposition == "error_500":
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"error": {"type": "api_error", "message": "Simulated server error."}},
                    )
                    return
                if disposition == "hang":
                    # Side effect already recorded; deliberately hold response past caller timeout.
                    store.wait_or_shutdown(hang_seconds)
                    try:
                        assert refund is not None
                        self._send_json(HTTPStatus.OK, refund)
                    except OSError:
                        return
                    return
                if disposition == "disconnect":
                    # Side effect already recorded; drop TCP connection before sending HTTP bytes.
                    self.connection.close()
                    return
                assert refund is not None
                self._send_json(HTTPStatus.OK, refund)
                return

            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": {"type": "invalid_request_error", "message": "Not found."}},
            )

    return _StripeTestHandler


class LocalStripeProvider:
    """Context-managed loopback HTTP server simulating Stripe Test Mode refund endpoints."""

    def __init__(self, *, host: str = DEFAULT_HOST, port: int = 0) -> None:
        if host != "127.0.0.1":
            raise ValueError("LocalStripeProvider must bind strictly to 127.0.0.1.")
        self._store = _ProviderStore()
        self._server = ThreadingHTTPServer((host, port), _make_handler(self._store))
        self._server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> LocalStripeProvider:
        if self._thread is None:
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._store.signal_shutdown()
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> LocalStripeProvider:
        return self.start()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()

    def set_mode(
        self,
        mode: ProviderMode,
        *,
        hang_seconds: float | None = None,
        lookup_unavailable: bool | None = None,
    ) -> None:
        self._store.set_mode(
            mode,
            hang_seconds=hang_seconds,
            lookup_unavailable=lookup_unavailable,
        )

    def settle_refund(self, refund_id: str, *, status: str = "succeeded") -> dict[str, Any] | None:
        return self._store.settle_refund(refund_id, status=status)

    def reset(self) -> None:
        self._store.reset()

    def snapshot(self) -> ProviderStateSnapshot:
        return self._store.snapshot()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m examples.local_stripe_provider.server",
        description="Deterministic loopback-only Stripe-compatible test provider for AgentGuard.",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Loopback TCP port.")
    parser.add_argument(
        "--mode",
        default="succeed",
        choices=sorted(_VALID_MODES),
        help="Initial refund response mode.",
    )
    parser.add_argument(
        "--hang-seconds",
        type=float,
        default=5.0,
        help="Delay used in hang_after_create mode.",
    )
    args = parser.parse_args(argv)

    provider = LocalStripeProvider(host=DEFAULT_HOST, port=args.port)
    provider.set_mode(args.mode, hang_seconds=args.hang_seconds)
    provider.start()
    print(
        json.dumps(
            {
                "status": "listening",
                "base_url": provider.base_url,
                "mode": args.mode,
                "hang_seconds": args.hang_seconds,
            }
        ),
        flush=True,
    )
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        provider.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
