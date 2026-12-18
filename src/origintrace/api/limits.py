"""Pure ASGI request body size limit middleware."""

import json
from collections.abc import Awaitable, Callable
from typing import Any

_SECURITY_HEADERS: list[tuple[bytes, bytes]] = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
]

_MULTIPART_OVERHEAD_BYTES = 64 * 1024


class _BodyTooLargeError(Exception):
    """Internal signal raised when streamed request bytes exceed the limit."""


async def _send_json_error(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    code: str,
    message: str,
) -> None:
    body = json.dumps({"error": {"code": code, "message": message}}).encode(
        "utf-8"
    )
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        *_SECURITY_HEADERS,
    ]
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": headers,
        }
    )
    await send({"type": "http.response.body", "body": body})


class BodySizeLimitMiddleware:
    """Enforce maximum HTTP request body sizes before buffering."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        max_upload_bytes: int,
        max_other_bytes: int = 1024 * 1024,
    ) -> None:
        self.app = app
        self.max_upload_bytes = max_upload_bytes
        self.max_other_bytes = max_other_bytes

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        content_type = ""
        content_length_raw: bytes | None = None
        for name, value in scope.get("headers", []):
            lowered = name.lower()
            if lowered == b"content-type":
                content_type = value.decode("latin-1").strip().lower()
            elif lowered == b"content-length":
                content_length_raw = value

        if content_type.startswith("multipart/form-data"):
            limit = self.max_upload_bytes + _MULTIPART_OVERHEAD_BYTES
        else:
            limit = self.max_other_bytes

        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw.decode("ascii").strip())
                if content_length < 0:
                    raise ValueError("negative")
            except (UnicodeDecodeError, ValueError):
                await _send_json_error(
                    send, 400, "bad_request", "Invalid Content-Length header."
                )
                return

            if content_length > limit:
                await _send_json_error(
                    send,
                    413,
                    "payload_too_large",
                    "The upload is larger than this server allows.",
                )
                return

        total_bytes = 0
        response_started = False

        async def _wrapped_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        async def _wrapped_receive() -> dict[str, Any]:
            nonlocal total_bytes
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > limit:
                    raise _BodyTooLargeError
            return message

        try:
            await self.app(scope, _wrapped_receive, _wrapped_send)
        except _BodyTooLargeError:
            if not response_started:
                await _send_json_error(
                    send,
                    413,
                    "payload_too_large",
                    "The upload is larger than this server allows.",
                )
