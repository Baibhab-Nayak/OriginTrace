"""Tests for BodySizeLimitMiddleware (raw ASGI and limits)."""

import asyncio
import json
from typing import Any

from origintrace.api.limits import BodySizeLimitMiddleware


def _run_asgi(
    middleware: BodySizeLimitMiddleware,
    headers: list[tuple[bytes, bytes]],
    chunks: list[bytes],
) -> tuple[int, dict[str, str], dict[str, Any]]:
    sent: list[dict[str, Any]] = []
    chunk_iter = iter(chunks)

    async def _receive() -> dict[str, Any]:
        try:
            body = next(chunk_iter)
            return {"type": "http.request", "body": body, "more_body": True}
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/test", "headers": headers}
    asyncio.run(middleware(scope, _receive, _send))

    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
    )
    resp_headers = {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in start["headers"]
    }
    return start["status"], resp_headers, json.loads(body.decode("utf-8"))


def test_content_length_short_circuits_without_calling_app_or_receive() -> None:
    """Verify oversized Content-Length returns 413 with security headers."""
    app_called = False
    receive_called = False

    async def _inner_app(scope, receive, send) -> None:
        nonlocal app_called
        app_called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def _receive() -> dict[str, Any]:
        nonlocal receive_called
        receive_called = True
        return {"type": "http.request", "body": b"", "more_body": False}

    sent: list[dict[str, Any]] = []

    async def _send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    mw = BodySizeLimitMiddleware(_inner_app, max_upload_bytes=100, max_other_bytes=50)
    scope = {
        "type": "http",
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", b"51"),
        ],
    }
    asyncio.run(mw(scope, _receive, _send))

    assert app_called is False
    assert receive_called is False
    start = sent[0]
    assert start["status"] == 413
    hdrs = {k.lower(): v for k, v in start["headers"]}
    assert hdrs[b"x-content-type-options"] == b"nosniff"
    assert hdrs[b"x-frame-options"] == b"DENY"
    assert hdrs[b"referrer-policy"] == b"no-referrer"


def test_bad_content_length_returns_400() -> None:
    """Verify non-integer or negative Content-Length returns 400."""

    async def _inner(scope, receive, send) -> None:
        raise AssertionError("Should not reach inner app")

    mw = BodySizeLimitMiddleware(_inner, max_upload_bytes=100, max_other_bytes=50)
    for bad in (b"abc", b"-1"):
        status, _hdrs, data = _run_asgi(
            mw, [(b"content-length", bad)], []
        )
        assert status == 400
        assert data["error"]["code"] == "bad_request"


def test_exact_limits_chunked_overflow_and_empty_body() -> None:
    """Verify exact boundaries, chunked overflow, and bodyless requests."""
    received_sizes: list[int] = []

    async def _inner(scope, receive, send) -> None:
        total = 0
        while True:
            msg = await receive()
            total += len(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        received_sizes.append(total)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send(
            {"type": "http.response.body", "body": json.dumps({"ok": True}).encode()}
        )

    mw = BodySizeLimitMiddleware(_inner, max_upload_bytes=100, max_other_bytes=50)
    multipart_limit = 100 + 64 * 1024

    # Bodyless request passes
    s0, _, d0 = _run_asgi(mw, [], [])
    assert s0 == 200 and d0 == {"ok": True}

    # Exact non-multipart limit passes; +1 byte fails
    s1, _, _ = _run_asgi(
        mw, [(b"content-type", b"application/json")], [b"a" * 50]
    )
    assert s1 == 200
    s2, _, _ = _run_asgi(
        mw, [(b"content-type", b"application/json")], [b"a" * 30, b"a" * 21]
    )
    assert s2 == 413

    # Exact multipart limit passes; +1 byte fails
    s3, _, _ = _run_asgi(
        mw,
        [(b"content-type", b"multipart/form-data; boundary=abc")],
        [b"b" * multipart_limit],
    )
    assert s3 == 200
    s4, _, _ = _run_asgi(
        mw,
        [(b"content-type", b"multipart/form-data; boundary=abc")],
        [b"b" * multipart_limit, b"x"],
    )
    assert s4 == 413
