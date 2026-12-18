"""Authentication endpoints: register, login, logout, and current user."""

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from origintrace import security
from origintrace.api.deps import (
    get_current_user,
    get_session,
    get_settings_dep,
    rate_limit_ip,
)
from origintrace.api.errors import ApiError
from origintrace.api.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from origintrace.api.settings import Settings
from origintrace.db import account_repository, auth_repository, repository
from origintrace.db.repository import DuplicateUserError

router = APIRouter(prefix="/auth", tags=["auth"])


def _email_throttle_key(normalized_email: str) -> str:
    return hashlib.sha256(normalized_email.encode("utf-8")).hexdigest()[:32]


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    response_model=UserResponse,
    dependencies=[Depends(rate_limit_ip("register_ip"))],
)
def register_user(
    payload: RegisterRequest, session: Session = Depends(get_session)
) -> UserResponse:
    """Register a new user account with scrypt password hashing."""
    try:
        security.validate_password(payload.password, payload.email)
    except ValueError as exc:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
            fields=[{"field": "body.password", "problem": str(exc)}],
        ) from exc

    password_hash = security.hash_password(payload.password)
    try:
        repository.create_user(session, payload.email, password_hash)
    except DuplicateUserError as exc:
        raise ApiError(
            status_code=409,
            code="conflict",
            message="An account with this email already exists.",
        ) from exc
    except ValueError as exc:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
            fields=[{"field": "body.email", "problem": str(exc)}],
        ) from exc

    user = repository.get_user_by_email(session, payload.email)
    if user is None:
        raise RuntimeError("User record missing.")
    return UserResponse(**user)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_ip("login_ip"))],
)
def login_user(
    request: Request,
    payload: LoginRequest,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings_dep),
) -> TokenResponse:
    """Authenticate credentials and issue a single-use-returned bearer token."""
    normalized_email = payload.email.strip().lower()
    email_key = _email_throttle_key(normalized_email)
    limiter = request.app.state.rate_limiter
    limiter.check("login_email_failures", email_key, consume=False)

    stored_hash = repository.get_password_hash(session, normalized_email)

    if stored_hash is None:
        security.dummy_verify(payload.password)
        limiter.hit("login_email_failures", email_key)
        raise ApiError(
            status_code=401,
            code="invalid_credentials",
            message="Incorrect email or password.",
        )

    if not security.verify_password(payload.password, stored_hash):
        limiter.hit("login_email_failures", email_key)
        raise ApiError(
            status_code=401,
            code="invalid_credentials",
            message="Incorrect email or password.",
        )

    limiter.reset("login_email_failures", email_key)
    user = repository.get_user_by_email(session, normalized_email)
    if user is None:
        raise RuntimeError("User record missing.")

    now_dt = datetime.now(timezone.utc)
    now_str = auth_repository.utc_str(now_dt)
    expires_at = auth_repository.utc_str(
        now_dt + timedelta(hours=settings.token_ttl_hours)
    )

    auth_repository.delete_expired_tokens(session, user["id"], now_str)
    raw_token = security.generate_token()
    token_hash = security.hash_token(raw_token)
    auth_repository.create_token(session, user["id"], token_hash, expires_at)

    return TokenResponse(
        access_token=raw_token,
        token_type="bearer",
        expires_at=expires_at,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout_user(
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    """Revoke the currently presented bearer token."""
    now_str = auth_repository.utc_str(datetime.now(timezone.utc))
    auth_repository.revoke_token(session, current_user["token_hash"], now_str)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
def logout_all_sessions(
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    """Revoke every active bearer token for the authenticated user."""
    now_str = auth_repository.utc_str(datetime.now(timezone.utc))
    auth_repository.revoke_all_tokens_for_user(
        session, current_user["user_id"], now_str
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    request: Request,
    payload: ChangePasswordRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    """Change password, revoke other tokens, and keep the current session."""
    email_key = _email_throttle_key(current_user["email"])
    limiter = request.app.state.rate_limiter
    limiter.check("login_email_failures", email_key, consume=False)

    stored_hash = repository.get_password_hash(session, current_user["email"])
    if stored_hash is None or not security.verify_password(
        payload.current_password, stored_hash
    ):
        limiter.hit("login_email_failures", email_key)
        raise ApiError(
            status_code=403,
            code="invalid_credentials",
            message="Current password is incorrect.",
            fields=[
                {
                    "field": "body.current_password",
                    "problem": "Current password is incorrect.",
                }
            ],
        )

    try:
        security.validate_password(payload.new_password, current_user["email"])
    except ValueError as exc:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
            fields=[{"field": "body.new_password", "problem": str(exc)}],
        ) from exc

    if payload.new_password == payload.current_password:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
            fields=[
                {
                    "field": "body.new_password",
                    "problem": "New password must differ from current password.",
                }
            ],
        )

    limiter.reset("login_email_failures", email_key)
    new_hash = security.hash_password(payload.new_password)
    account_repository.update_password_hash(
        session, current_user["user_id"], new_hash
    )
    now_str = auth_repository.utc_str(datetime.now(timezone.utc))
    account_repository.revoke_all_tokens_except(
        session, current_user["user_id"], current_user["token_hash"], now_str
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> UserResponse:
    """Return the authenticated user's profile."""
    user = repository.get_user_by_email(session, current_user["email"])
    if user is None:
        raise RuntimeError("User record missing.")
    return UserResponse(**user)
