"""Pure ASGI middleware for request-body size limits and security response headers (M-07)."""

from __future__ import annotations

import json
from uuid import uuid4

from starlette.types import ASGIApp, Message, Receive, Scope, Send

DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB (matches deploy/nginx/agentguard.conf).
_HSTS_HEADER_VALUE = b"max-age=63072000; includeSubDomains"
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})


def _parse_content_length(headers: list[tuple[bytes, bytes]]) -> tuple[int | None, bool]:
    """Return ``(declared_length, is_valid)`` across all Content-Length headers."""
    values = [val for name, val in headers if name.lower() == b"content-length"]
    if not values:
        return None, True
    if len(values) != 1:
        return None, False
    raw = values[0].strip()
    if not raw or not raw.isdigit():
        return None, False
    try:
        parsed = int(raw)
    except ValueError:
        return None, False
    if parsed < 0:
        return None, False
    return parsed, True


def _is_chunked(headers: list[tuple[bytes, bytes]]) -> bool:
    for name, val in headers:
        if name.lower() == b"transfer-encoding" and b"chunked" in val.lower():
            return True
    return False


async def _send_json_error(
    send: Send,
    *,
    status_code: int,
    code: str,
    message: str,
) -> None:
    correlation_id = f"corr_{uuid4()}"
    payload = {
        "error": {
            "code": code,
            "message": message,
            "correlation_id": correlation_id,
        }
    }
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"x-correlation-id", correlation_id.encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class RequestBodySizeLimitMiddleware:
    """Enforce a hard byte limit on HTTP request bodies before JSON parsing or route dispatch.

    - Rejects duplicate, malformed, or negative ``Content-Length`` headers with HTTP 400.
    - Rejects declared ``Content-Length > max_bytes`` with HTTP 413 without reading the body.
    - Counts actual streamed bytes up to ``max_bytes`` (never buffers unbounded payloads) and
      rejects chunked or misleading-length bodies exceeding ``max_bytes`` with HTTP 413 before
      invoking the downstream FastAPI app.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
    ) -> None:
        self.app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        declared_length, valid_length = _parse_content_length(headers)
        if not valid_length:
            await _send_json_error(
                send,
                status_code=400,
                code="BAD_REQUEST",
                message="Invalid Content-Length header.",
            )
            return
        if declared_length is not None and declared_length > self._max_bytes:
            await _send_json_error(
                send,
                status_code=413,
                code="PAYLOAD_TOO_LARGE",
                message="Request body exceeds maximum allowed size.",
            )
            return

        method = str(scope.get("method", "")).upper()
        may_have_body = (
            method in _BODY_METHODS or (declared_length or 0) > 0 or _is_chunked(headers)
        )
        if not may_have_body:
            await self.app(scope, receive, send)
            return

        # Bound streamed body reads to max_bytes before invoking downstream JSON parsing.
        buffered_messages: list[Message] = []
        total_bytes = 0
        while True:
            message = await receive()
            msg_type = message.get("type")
            if msg_type == "http.disconnect":
                buffered_messages.append(message)
                break
            if msg_type != "http.request":
                buffered_messages.append(message)
                continue
            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > self._max_bytes:
                await _send_json_error(
                    send,
                    status_code=413,
                    code="PAYLOAD_TOO_LARGE",
                    message="Request body exceeds maximum allowed size.",
                )
                return
            buffered_messages.append(message)
            if not message.get("more_body", False):
                break

        idx = 0

        async def replay_receive() -> Message:
            nonlocal idx
            if idx < len(buffered_messages):
                msg = buffered_messages[idx]
                idx += 1
                return msg
            return await receive()

        await self.app(scope, replay_receive, send)


class SecurityHeadersMiddleware:
    """Attach baseline security headers to all HTTP responses without clobbering existing ones."""

    def __init__(self, app: ASGIApp, *, enable_hsts: bool = False) -> None:
        self.app = app
        self._enable_hsts = enable_hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        is_api_path = path == "/api" or path.startswith("/api/")

        async def send_with_headers(message: Message) -> None:
            if message.get("type") == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers") or [])
                existing = {name.lower() for name, _ in raw_headers}

                def _set_default(name: bytes, value: bytes) -> None:
                    if name.lower() not in existing:
                        raw_headers.append((name, value))
                        existing.add(name.lower())

                _set_default(b"x-content-type-options", b"nosniff")
                _set_default(b"x-frame-options", b"DENY")
                _set_default(b"referrer-policy", b"strict-origin-when-cross-origin")
                if is_api_path:
                    _set_default(b"cache-control", b"no-store")
                if self._enable_hsts:
                    _set_default(b"strict-transport-security", _HSTS_HEADER_VALUE)

                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


__all__: list[str] = [
    "DEFAULT_MAX_REQUEST_BODY_BYTES",
    "RequestBodySizeLimitMiddleware",
    "SecurityHeadersMiddleware",
]
