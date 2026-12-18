"""Production ASGI application serving the API under /api and static frontend."""

import mimetypes
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.requests import Request
from starlette.routing import Route

from origintrace.api.logging_setup import configure_logging
from origintrace.api.main import create_app

_EXPLICIT_MIME: dict[str, str] = {
    ".js": "text/javascript",
    ".css": "text/css",
    ".woff2": "font/woff2",
    ".json": "application/json",
}

_FRONTEND_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' blob: data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)
_API_CSP = "default-src 'none'; frame-ancestors 'none'"
_DOCS_PATHS = frozenset({"/api/docs", "/api/redoc", "/api/openapi.json"})


class _SecurityHeadersMiddleware:
    """Pure ASGI middleware adding hardened headers to every response."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        hsts: bool,
        enable_docs: bool,
    ) -> None:
        self.app = app
        self.hsts = hsts
        self.enable_docs = enable_docs

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))

        async def _wrapped_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers: list[tuple[bytes, bytes]] = list(
                    message.get("headers", [])
                )
                present = {name.lower() for name, _val in headers}

                def _add(name: bytes, value: bytes) -> None:
                    if name not in present:
                        headers.append((name, value))
                        present.add(name)

                _add(b"x-content-type-options", b"nosniff")
                _add(b"x-frame-options", b"DENY")
                _add(b"referrer-policy", b"no-referrer")
                _add(
                    b"permissions-policy",
                    b"camera=(), microphone=(), geolocation=(), payment=()",
                )
                _add(b"cross-origin-opener-policy", b"same-origin")
                _add(b"cross-origin-resource-policy", b"same-origin")

                if path == "/api" or path.startswith("/api/"):
                    if not (self.enable_docs and path in _DOCS_PATHS):
                        _add(
                            b"content-security-policy",
                            _API_CSP.encode("ascii"),
                        )
                else:
                    _add(
                        b"content-security-policy",
                        _FRONTEND_CSP.encode("ascii"),
                    )

                if self.hsts:
                    _add(
                        b"strict-transport-security",
                        b"max-age=31536000; includeSubDomains",
                    )

                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _wrapped_send)


def _not_found_json() -> JSONResponse:
    return JSONResponse(
        status_code=404,
        content={"error": {"code": "not_found", "message": "Not found."}},
    )


def _content_type_for(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in _EXPLICIT_MIME:
        return _EXPLICIT_MIME[suffix]
    guessed, _enc = mimetypes.guess_type(path.name)
    return guessed or "application/octet-stream"


def create_production_app(
    database_url: str | None = None,
    frontend_dir: str | None = None,
) -> FastAPI:
    """Create the combined production app serving /api and optional frontend."""
    configure_logging()
    api_app = create_app(database_url)
    settings = api_app.state.settings

    resolved_dir = (
        frontend_dir if frontend_dir is not None else settings.frontend_dir
    )
    frontend_root: Path | None = None
    if resolved_dir is not None:
        frontend_root = Path(resolved_dir).resolve()
        if (
            not frontend_root.is_dir()
            or not (frontend_root / "index.html").is_file()
        ):
            api_app.state.engine.dispose()
            raise RuntimeError("Frontend build not found.")

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with api_app.router.lifespan_context(api_app):
            yield

    root = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    root.mount("/api", api_app)

    async def _serve_frontend(request: Request) -> Response:
        if frontend_root is None:
            return _not_found_json()

        raw_rel = request.path_params.get("path", "")
        if "\x00" in raw_rel or "\\" in raw_rel:
            return _not_found_json()

        segments = [seg for seg in raw_rel.split("/") if seg]
        if any(seg == ".." or seg.startswith(".") for seg in segments):
            return _not_found_json()

        rel_posix = "/".join(segments)
        target = (
            (frontend_root / rel_posix).resolve()
            if rel_posix
            else (frontend_root / "index.html").resolve()
        )
        if not target.is_relative_to(frontend_root):
            return _not_found_json()

        is_asset = False
        if target.is_file():
            is_asset = rel_posix.startswith("assets/")
        else:
            last = segments[-1] if segments else ""
            if "." in last:
                return _not_found_json()
            target = (frontend_root / "index.html").resolve()
            if not target.is_relative_to(frontend_root) or not target.is_file():
                return _not_found_json()

        stat = target.stat()
        etag = f'"{stat.st_size:x}-{stat.st_mtime_ns:x}"'
        cache_control = (
            "public, max-age=31536000, immutable" if is_asset else "no-cache"
        )
        headers = {"ETag": etag, "Cache-Control": cache_control}

        if_none_match = request.headers.get("if-none-match")
        if if_none_match and (if_none_match.strip() == etag or if_none_match.strip() == "*"):
            return Response(status_code=304, headers=headers)

        media_type = _content_type_for(target)
        if request.method == "HEAD":
            return Response(
                status_code=200,
                media_type=media_type,
                headers={**headers, "Content-Length": str(stat.st_size)},
            )
        return FileResponse(target, media_type=media_type, headers=headers)

    root.router.routes.append(
        Route("/", _serve_frontend, methods=["GET", "HEAD"])
    )
    root.router.routes.append(
        Route("/{path:path}", _serve_frontend, methods=["GET", "HEAD"])
    )

    root.add_middleware(
        _SecurityHeadersMiddleware,
        hsts=settings.hsts,
        enable_docs=settings.enable_docs,
    )
    return root
