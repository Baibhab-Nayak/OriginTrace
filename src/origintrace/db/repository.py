"""Database repository functions returning plain Python structures."""

import json
from typing import Any

from sqlalchemy import literal_column, select
from sqlalchemy.orm import Session

from origintrace.core.canonical import canonical_json_str
from origintrace.core.records import SCHEMA_VERSION, compute_record_hash
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    OUTCOME_NO_MATCH,
)
from origintrace.db.models import (
    ProvenanceRecord,
    SigningKey,
    User,
    VerificationLog,
)

_HEX_CHARS = frozenset("0123456789abcdef")
_VALID_KEY_STATUSES = frozenset({"active", "retired"})
_VALID_OUTCOMES = frozenset(
    {OUTCOME_EXACT_MATCH, OUTCOME_NO_MATCH, OUTCOME_INSUFFICIENT}
)
_ENVELOPE_KEYS = frozenset(
    {"record", "record_hash", "signature", "public_key_id"}
)


class RepositoryError(Exception):
    """Base exception for database repository errors."""


class DuplicateUserError(RepositoryError):
    """Raised when creating a user with an already-registered email."""


class DuplicateRecordError(RepositoryError):
    """Raised on duplicate record_id or duplicate (user_id, file_sha256)."""


class UserNotFoundError(RepositoryError):
    """Raised when a referenced user_id does not exist."""


class ParentNotFoundError(RepositoryError):
    """Raised when a referenced parent_record_id does not exist."""


class InvalidEnvelopeError(RepositoryError):
    """Raised when an envelope fails structural or record_hash validation."""


class KeyConflictError(RepositoryError):
    """Raised when a key_id already exists with a different public key PEM."""


def _normalize_email(email: str) -> str:
    if not isinstance(email, str):
        raise ValueError("email must be a string")
    normalized = email.strip().lower()
    if len(normalized) > 254 or normalized.count("@") != 1:
        raise ValueError("Invalid email address")
    local, domain = normalized.split("@")
    if not local or not domain:
        raise ValueError("Invalid email address")
    return normalized


def _normalize_sha256(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("file_sha256 must be a 64-character hex string")
    normalized = value.lower()
    if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
        raise ValueError("file_sha256 must be a 64-character hex string")
    return normalized


def _is_lowercase_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value)
    )


def _row_to_envelope(row: ProvenanceRecord) -> dict[str, Any]:
    return {
        "record": json.loads(row.record_json),
        "record_hash": row.record_hash,
        "signature": row.signature,
        "public_key_id": row.public_key_id,
    }


def create_user(session: Session, email: str, password_hash: str) -> int:
    """Create a user with normalized email and return its integer id."""
    normalized_email = _normalize_email(email)
    if not isinstance(password_hash, str) or not password_hash:
        raise ValueError("password_hash must be a non-empty string")

    existing = session.scalar(
        select(User.id).where(User.email == normalized_email)
    )
    if existing is not None:
        raise DuplicateUserError("A user with this email already exists")

    user = User(email=normalized_email, password_hash=password_hash)
    session.add(user)
    session.flush()
    return user.id


def get_user_by_email(session: Session, email: str) -> dict[str, Any] | None:
    """Return user metadata (excluding password_hash) by email, or None."""
    normalized_email = email.strip().lower()
    user = session.scalar(select(User).where(User.email == normalized_email))
    if user is None:
        return None
    return {
        "id": user.id,
        "email": user.email,
        "created_at": user.created_at,
    }


def get_password_hash(session: Session, email: str) -> str | None:
    """Return the stored password_hash for an email, or None."""
    normalized_email = email.strip().lower()
    return session.scalar(
        select(User.password_hash).where(User.email == normalized_email)
    )


def add_signing_key(
    session: Session,
    key_id: str,
    public_key_pem: str,
    status: str = "active",
) -> None:
    """Register a public signing key idempotently, or raise KeyConflictError."""
    if status not in _VALID_KEY_STATUSES:
        raise ValueError("status must be 'active' or 'retired'")

    existing = session.get(SigningKey, key_id)
    if existing is not None:
        if existing.public_key_pem == public_key_pem:
            return
        raise KeyConflictError(
            "Signing key ID already exists with a different public key"
        )

    session.add(
        SigningKey(key_id=key_id, public_key_pem=public_key_pem, status=status)
    )
    session.flush()


def get_signing_key(session: Session, key_id: str) -> dict[str, Any] | None:
    """Return stored signing key metadata by key_id, or None."""
    row = session.get(SigningKey, key_id)
    if row is None:
        return None
    return {
        "key_id": row.key_id,
        "public_key_pem": row.public_key_pem,
        "status": row.status,
        "created_at": row.created_at,
    }


def retire_signing_key(session: Session, key_id: str) -> bool:
    """Mark a signing key as retired; return True only if its status changed."""
    row = session.get(SigningKey, key_id)
    if row is None or row.status == "retired":
        return False
    row.status = "retired"
    session.flush()
    return True


def save_envelope(
    session: Session, user_id: int, envelope: dict[str, Any]
) -> str:
    """Validate and persist a signed provenance envelope; return record_id."""
    if session.get(User, user_id) is None:
        raise UserNotFoundError(f"User {user_id} does not exist")

    if (
        not isinstance(envelope, dict)
        or frozenset(envelope.keys()) != _ENVELOPE_KEYS
    ):
        raise InvalidEnvelopeError("Envelope must contain exact required keys")

    record = envelope["record"]
    record_hash = envelope["record_hash"]
    signature = envelope["signature"]
    public_key_id = envelope["public_key_id"]

    if (
        not isinstance(record, dict)
        or not isinstance(record_hash, str)
        or not isinstance(signature, str)
        or not isinstance(public_key_id, str)
    ):
        raise InvalidEnvelopeError("Envelope fields have invalid types")

    record_id = record.get("record_id")
    file_sha256 = record.get("file_sha256")
    schema_version = record.get("schema_version")
    if (
        not isinstance(record_id, str)
        or not _is_lowercase_sha256(file_sha256)
        or type(schema_version) is not int
        or schema_version != SCHEMA_VERSION
    ):
        raise InvalidEnvelopeError(
            "Record is missing required fields or has unsupported schema_version"
        )

    try:
        computed_hash = compute_record_hash(record)
        canonical_text = canonical_json_str(record)
    except (TypeError, ValueError) as exc:
        raise InvalidEnvelopeError("Record is not valid canonical JSON") from exc

    if record_hash != computed_hash:
        raise InvalidEnvelopeError("Envelope record_hash does not match record")

    parent_record_id = record.get("parent_record_id")
    if parent_record_id is not None:
        if (
            not isinstance(parent_record_id, str)
            or session.get(ProvenanceRecord, parent_record_id) is None
        ):
            raise ParentNotFoundError("Parent provenance record does not exist")

    if session.get(ProvenanceRecord, record_id) is not None:
        raise DuplicateRecordError("A record with this record_id already exists")

    dup_user_file = session.scalar(
        select(ProvenanceRecord.record_id).where(
            ProvenanceRecord.user_id == user_id,
            ProvenanceRecord.file_sha256 == file_sha256,
        )
    )
    if dup_user_file is not None:
        raise DuplicateRecordError(
            "This user has already registered a record for this file hash"
        )

    row = ProvenanceRecord(
        record_id=record_id,
        user_id=user_id,
        file_sha256=file_sha256,
        record_json=canonical_text,
        record_hash=record_hash,
        signature=signature,
        public_key_id=public_key_id,
        parent_record_id=parent_record_id,
    )
    session.add(row)
    session.flush()
    return record_id


def get_envelope(session: Session, record_id: str) -> dict[str, Any] | None:
    """Retrieve a stored provenance envelope by record_id, or None."""
    row = session.get(ProvenanceRecord, record_id)
    if row is None:
        return None
    return _row_to_envelope(row)


def find_envelopes_by_file_hash(
    session: Session, file_sha256: str
) -> list[dict[str, Any]]:
    """Return all envelopes matching file_sha256 across all users, oldest first."""
    normalized = _normalize_sha256(file_sha256)
    stmt = select(ProvenanceRecord).where(
        ProvenanceRecord.file_sha256 == normalized
    )
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        stmt = stmt.order_by(
            ProvenanceRecord.created_at.asc(), literal_column("rowid").asc()
        )
    else:
        stmt = stmt.order_by(ProvenanceRecord.created_at.asc())
    rows = session.scalars(stmt).all()
    return [_row_to_envelope(row) for row in rows]


def list_envelopes_for_user(
    session: Session, user_id: int
) -> list[dict[str, Any]]:
    """Return all envelopes registered by user_id, newest first."""
    stmt = select(ProvenanceRecord).where(ProvenanceRecord.user_id == user_id)
    bind = session.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        stmt = stmt.order_by(
            ProvenanceRecord.created_at.desc(), literal_column("rowid").desc()
        )
    else:
        stmt = stmt.order_by(ProvenanceRecord.created_at.desc())
    rows = session.scalars(stmt).all()
    return [_row_to_envelope(row) for row in rows]


def log_verification(
    session: Session,
    submitted_sha256: str,
    matched_record_id: str | None,
    outcome: str,
) -> int:
    """Record a verification outcome without storing file content or paths."""
    normalized = _normalize_sha256(submitted_sha256)
    if outcome not in _VALID_OUTCOMES:
        raise ValueError("Invalid verification outcome")

    if matched_record_id is not None:
        if session.get(ProvenanceRecord, matched_record_id) is None:
            raise ValueError("matched_record_id does not exist")

    entry = VerificationLog(
        submitted_sha256=normalized,
        matched_record_id=matched_record_id,
        outcome=outcome,
    )
    session.add(entry)
    session.flush()
    return entry.id
