"""FastAPI dependency providers for settings, DB sessions, auth, and signer."""

import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from origintrace import keymanager, security
from origintrace.api.errors import ApiError
from origintrace.api.ratelimit import client_ip
from origintrace.api.settings import Settings
from origintrace.core.signing import SigningError
from origintrace.db import auth_repository
from origintrace.db.session import session_scope
from origintrace.keymanager import (
    KeyFilePermissionError,
    KeyIntegrityError,
    KeyRetiredError,
    Signer,
)

_MAX_BEARER_TOKEN_LEN = 200
_SIGNER_LOCK = threading.Lock()


def get_settings_dep(request: Request) -> Settings:
    """Return the application Settings instance stored on app.state."""
    return request.app.state.settings


def get_session(request: Request) -> Iterator[Session]:
    """Yield a transactional SQLAlchemy Session per request."""
    session: Session = request.app.state.session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _unauthorized() -> ApiError:
    return ApiError(
        status_code=401,
        code="unauthorized",
        message="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request, session: Session = Depends(get_session)
) -> dict[str, Any]:
    """Authenticate a Bearer token from Authorization and return user info."""
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise _unauthorized()

    parts = auth_header.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise _unauthorized()

    token = parts[1]
    if not token or len(token) > _MAX_BEARER_TOKEN_LEN:
        raise _unauthorized()

    token_hash = security.hash_token(token)
    now_str = auth_repository.utc_str(datetime.now(timezone.utc))
    user_info = auth_repository.get_token_user(session, token_hash, now_str)
    if user_info is None:
        raise _unauthorized()

    return {
        "id": user_info["user_id"],
        "email": user_info["email"],
        "token_hash": token_hash,
    }


def get_signer(request: Request) -> Signer:
    """Lazily load and cache the server's Ed25519 Signer on app.state."""
    with _SIGNER_LOCK:
        cached: Signer | None = getattr(request.app.state, "signer", None)
        if cached is not None:
            return cached
        try:
            with session_scope(request.app.state.session_factory) as signer_session:
                signer = keymanager.load_signer(signer_session)
        except (
            FileNotFoundError,
            KeyRetiredError,
            KeyIntegrityError,
            KeyFilePermissionError,
            SigningError,
        ) as exc:
            raise ApiError(
                status_code=503,
                code="signing_unavailable",
                message="The server's signing key is not available.",
            ) from exc
        request.app.state.signer = signer
        return signer


def clear_signer(request: Request) -> None:
    """Remove any cached Signer from app.state."""
    with _SIGNER_LOCK:
        request.app.state.signer = None


def rate_limit_ip(bucket: str) -> Callable[[Request], None]:
    """Build a dependency enforcing an IP-keyed rate-limit bucket."""

    def _check_ip(request: Request) -> None:
        limiter = request.app.state.rate_limiter
        ip = client_ip(request, request.app.state.settings.trust_forwarded_for)
        limiter.check(bucket, ip)

    return _check_ip


def rate_limit_user(bucket: str) -> Callable[..., None]:
    """Build a dependency enforcing a user-ID-keyed rate-limit bucket."""

    def _check_user(
        request: Request,
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> None:
        limiter = request.app.state.rate_limiter
        limiter.check(bucket, str(current_user["id"]))

    return _check_user
