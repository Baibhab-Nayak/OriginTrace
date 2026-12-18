"""Database repository helpers for bearer authentication tokens."""

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from origintrace.db.models import AuthToken, User
from origintrace.db.repository import UserNotFoundError

_HEX_CHARS = frozenset("0123456789abcdef")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def utc_str(dt: datetime) -> str:
    """Format a timezone-aware datetime as YYYY-MM-DDTHH:MM:SSZ in UTC."""
    if (
        not isinstance(dt, datetime)
        or dt.tzinfo is None
        or dt.utcoffset() is None
    ):
        raise ValueError("dt must be a timezone-aware datetime")
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_token_hash(token_hash: str) -> None:
    if (
        not isinstance(token_hash, str)
        or len(token_hash) != 64
        or any(ch not in _HEX_CHARS for ch in token_hash)
    ):
        raise ValueError("token_hash must be a 64-character lowercase hex string")


def _validate_timestamp(ts: str) -> None:
    if not isinstance(ts, str) or not _TIMESTAMP_RE.match(ts):
        raise ValueError("timestamp must match YYYY-MM-DDTHH:MM:SSZ")


def create_token(
    session: Session, user_id: int, token_hash: str, expires_at: str
) -> int:
    """Store a new token hash for user_id and return the token row id."""
    _validate_token_hash(token_hash)
    _validate_timestamp(expires_at)

    if session.get(User, user_id) is None:
        raise UserNotFoundError(f"User {user_id} does not exist")

    existing = session.scalar(
        select(AuthToken.id).where(AuthToken.token_hash == token_hash)
    )
    if existing is not None:
        raise ValueError("Duplicate token_hash")

    row = AuthToken(
        user_id=user_id,
        token_hash=token_hash,
        expires_at=expires_at,
    )
    session.add(row)
    session.flush()
    return row.id


def get_token_user(
    session: Session, token_hash: str, now: str
) -> dict[str, Any] | None:
    """Return token_id, user_id, and email if token is active and unexpired."""
    _validate_token_hash(token_hash)
    _validate_timestamp(now)

    stmt = (
        select(AuthToken.id, User.id, User.email)
        .join(User, AuthToken.user_id == User.id)
        .where(
            AuthToken.token_hash == token_hash,
            AuthToken.revoked_at.is_(None),
            AuthToken.expires_at > now,
        )
    )
    row = session.execute(stmt).first()
    if row is None:
        return None
    return {"token_id": row[0], "user_id": row[1], "email": row[2]}


def revoke_token(session: Session, token_hash: str, now: str) -> bool:
    """Revoke a token by its hash; return True only if it was unrevoked."""
    _validate_token_hash(token_hash)
    _validate_timestamp(now)

    row = session.scalar(
        select(AuthToken).where(AuthToken.token_hash == token_hash)
    )
    if row is None or row.revoked_at is not None:
        return False
    row.revoked_at = now
    session.flush()
    return True


def revoke_all_tokens_for_user(
    session: Session, user_id: int, now: str
) -> int:
    """Revoke all active tokens for user_id and return the count revoked."""
    _validate_timestamp(now)
    result = session.execute(
        update(AuthToken)
        .where(AuthToken.user_id == user_id, AuthToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    session.flush()
    return int(result.rowcount or 0)


def delete_expired_tokens(session: Session, user_id: int, now: str) -> int:
    """Delete user_id's tokens whose expires_at <= now and return count."""
    _validate_timestamp(now)
    result = session.execute(
        delete(AuthToken).where(
            AuthToken.user_id == user_id, AuthToken.expires_at <= now
        )
    )
    session.flush()
    return int(result.rowcount or 0)
