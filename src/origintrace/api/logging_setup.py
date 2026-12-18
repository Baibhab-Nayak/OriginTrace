"""Structured JSON logging and HTTP access-log middleware."""

import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

_VALID_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR"})
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_HANDLER_ATTR = "_origintrace_json_handler"
_EXTRA_FIELDS = ("method", "path", "status", "duration_ms", "request_id")


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in _EXTRA_FIELDS:
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str | None = None) -> None:
    """Idempotently install JSON-lines logging on the 'origintrace' logger."""
    raw = (
        level if level is not None else os.environ.get("ORIGINTRACE_LOG_LEVEL", "INFO")
    )
    chosen = raw.strip().upper()
    if chosen not in _VALID_LEVELS:
        raise ValueError(
            "ORIGINTRACE_LOG_LEVEL must be one of DEBUG, INFO, WARNING, ERROR."
        )

    logger = logging.getLogger("origintrace")
    logger.setLevel(getattr(logging, chosen))
    logger.propagate = False

    if not any(getattr(h, _HANDLER_ATTR, False) for h in logger.handlers):
        handler = logging.StreamHandler()
        handler.setFormatter(_JsonFormatter())
        setattr(handler, _HANDLER_ATTR, True)
        logger.addHandler(handler)


class RequestLogMiddleware:
    """Pure ASGI middleware that assigns X-Request-ID and logs safe access lines."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self._logger = logging.getLogger("origintrace.access")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        req_id: str | None = None
        for name, value in scope.get("headers", []):
            if name.lower() == b"x-request-id":
                candidate = value.decode("latin-1").strip()
                if _REQUEST_ID_RE.fullmatch(candidate):
                    req_id = candidate
                break
        if req_id is None:
            req_id = uuid.uuid4().hex

        method = scope.get("method", "GET")
        path = scope.get("path", "/")
        start = time.monotonic()
        status_code = 500

        async def _send(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() != b"x-request-id"
                ]
                headers.append((b"x-request-id", req_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, _send)
        except BaseException:
            duration_ms = int((time.monotonic() - start) * 1000)
            self._logger.info(
                "request",
                extra={
                    "method": method,
                    "path": path,
                    "status": 500,
                    "duration_ms": duration_ms,
                    "request_id": req_id,
                },
            )
            raise
        else:
            duration_ms = int((time.monotonic() - start) * 1000)
            self._logger.info(
                "request",
                extra={
                    "method": method,
                    "path": path,
                    "status": status_code,
                    "duration_ms": duration_ms,
                    "request_id": req_id,
                },
            )
