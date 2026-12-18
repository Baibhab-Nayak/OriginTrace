"""Database repository helpers for account password updates and session revocation."""

from sqlalchemy import update
from sqlalchemy.orm import Session

from origintrace.db.auth_repository import _validate_timestamp, _validate_token_hash
from origintrace.db.models import AuthToken, User
from origintrace.db.repository import UserNotFoundError


def update_password_hash(
    session: Session, user_id: int, new_hash: str
) -> None:
    """Update password_hash for user_id without committing."""
    if not isinstance(new_hash, str) or not new_hash:
        raise ValueError("new_hash must be a non-empty string")
    user = session.get(User, user_id)
    if user is None:
        raise UserNotFoundError(f"User {user_id} does not exist")
    user.password_hash = new_hash
    session.flush()


def revoke_all_tokens_except(
    session: Session, user_id: int, keep_token_hash: str, now: str
) -> int:
    """Revoke all active tokens for user_id except keep_token_hash."""
    _validate_token_hash(keep_token_hash)
    _validate_timestamp(now)
    result = session.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user_id,
            AuthToken.token_hash != keep_token_hash,
            AuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    session.flush()
    return int(result.rowcount or 0)
