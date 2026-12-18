"""FastAPI application factory for OriginTrace."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from alembic.script import ScriptDirectory
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

import origintrace
from origintrace.api.errors import install_error_handlers
from origintrace.api.limits import BodySizeLimitMiddleware
from origintrace.api.logging_setup import RequestLogMiddleware
from origintrace.api.ratelimit import RateLimiter
from origintrace.api.routes_auth import router as auth_router
from origintrace.api.routes_health import router as health_router
from origintrace.api.routes_records import router as records_router
from origintrace.api.routes_verify import router as verify_router
from origintrace.api.settings import get_settings
from origintrace.db import migrate
from origintrace.db.session import create_db_engine, make_session_factory


def create_app(
    database_url: str | None = None,
    *,
    rate_limiter: RateLimiter | None = None,
) -> FastAPI:
    """Construct and configure the OriginTrace FastAPI application."""
    settings = get_settings(database_url=database_url)
    engine = create_db_engine(settings.database_url)
    session_factory = make_session_factory(engine)
    limiter = (
        rate_limiter
        if rate_limiter is not None
        else RateLimiter(enabled=settings.rate_limit_enabled)
    )

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        head_rev = ScriptDirectory.from_config(
            migrate.get_alembic_config()
        ).get_current_head()
        current_rev = migrate.current_revision(settings.database_url)
        if current_rev is None or current_rev != head_rev:
            engine.dispose()
            raise RuntimeError(
                "Database is not up to date. "
                "Run: python -m alembic upgrade head"
            )
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title="OriginTrace API",
        version=origintrace.__version__,
        lifespan=_lifespan,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.rate_limiter = limiter

    install_error_handlers(app)

    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST", "DELETE"],
            allow_headers=["Authorization", "Content-Type"],
        )

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/auth"):
            response.headers["Cache-Control"] = "no-store"
        return response

    app.add_middleware(
        BodySizeLimitMiddleware,
        max_upload_bytes=settings.max_upload_mb * 1024 * 1024,
    )

    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(records_router)
    app.include_router(verify_router)
    app.add_middleware(RequestLogMiddleware)
    return app
