"""Read-only database query helpers for record ownership and summaries."""

import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from origintrace.core.records import RELATIONSHIPS
from origintrace.db.models import ProvenanceRecord, SigningKey

_HEX_LOWER = frozenset("0123456789abcdef")


def get_record_owner(session: Session, record_id: str) -> int | None:
    """Return the owner user_id for record_id, or None if not found."""
    return session.scalar(
        select(ProvenanceRecord.user_id).where(
            ProvenanceRecord.record_id == record_id
        )
    )


def count_records_for_user(session: Session, user_id: int) -> int:
    """Return total count of provenance records registered by user_id."""
    count = session.scalar(
        select(func.count())
        .select_from(ProvenanceRecord)
        .where(ProvenanceRecord.user_id == user_id)
    )
    return int(count or 0)


def _validate_record_filters(
    file_sha256_prefix: str | None, relationship: str | None
) -> tuple[str | None, str | None]:
    clean_prefix: str | None = None
    if file_sha256_prefix is not None:
        if (
            not isinstance(file_sha256_prefix, str)
            or not (4 <= len(file_sha256_prefix) <= 64)
            or any(ch not in _HEX_LOWER for ch in file_sha256_prefix)
        ):
            raise ValueError(
                "file_sha256_prefix must be 4 to 64 lowercase hex characters"
            )
        clean_prefix = file_sha256_prefix

    clean_rel: str | None = None
    if relationship is not None:
        if relationship not in RELATIONSHIPS:
            raise ValueError("Invalid relationship filter")
        clean_rel = relationship
    return clean_prefix, clean_rel


def _apply_record_filters(
    stmt: Any,
    user_id: int,
    file_sha256_prefix: str | None,
    relationship: str | None,
) -> Any:
    stmt = stmt.where(ProvenanceRecord.user_id == user_id)
    if file_sha256_prefix is not None:
        stmt = stmt.where(
            ProvenanceRecord.file_sha256.startswith(file_sha256_prefix)
        )
    if relationship is not None:
        stmt = stmt.where(
            func.json_extract(ProvenanceRecord.record_json, "$.relationship")
            == relationship
        )
    return stmt


def count_record_summaries(
    session: Session,
    user_id: int,
    *,
    file_sha256_prefix: str | None = None,
    relationship: str | None = None,
) -> int:
    """Return total count of matching provenance records for user_id."""
    prefix, rel = _validate_record_filters(file_sha256_prefix, relationship)
    stmt = _apply_record_filters(
        select(func.count()).select_from(ProvenanceRecord),
        user_id,
        prefix,
        rel,
    )
    return int(session.scalar(stmt) or 0)


def list_record_summaries(
    session: Session,
    user_id: int,
    limit: int,
    offset: int,
    *,
    file_sha256_prefix: str | None = None,
    relationship: str | None = None,
) -> list[dict[str, Any]]:
    """Return paginated record summaries for user_id, newest first."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
        raise ValueError("limit must be an integer between 1 and 100")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")

    prefix, rel = _validate_record_filters(file_sha256_prefix, relationship)
    stmt = _apply_record_filters(
        select(ProvenanceRecord), user_id, prefix, rel
    ).order_by(
        ProvenanceRecord.created_at.desc(),
        ProvenanceRecord.record_id.desc(),
    ).limit(limit).offset(offset)

    rows = session.scalars(stmt).all()

    summaries: list[dict[str, Any]] = []
    for row in rows:
        record = json.loads(row.record_json)
        summaries.append(
            {
                "record_id": row.record_id,
                "file_sha256": row.file_sha256,
                "relationship": record["relationship"],
                "registered_by": record["registered_by"],
                "registered_at": record["registered_at"],
                "parent_record_id": row.parent_record_id,
                "mime_type": record["mime_type"],
                "created_at": row.created_at,
            }
        )
    return summaries


def list_signing_keys(
    session: Session, limit: int = 100
) -> list[dict[str, Any]]:
    """Return registered signing key summaries, newest first."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
        raise ValueError("limit must be an integer between 1 and 100")

    rows = session.scalars(
        select(SigningKey)
        .order_by(SigningKey.created_at.desc(), SigningKey.key_id.desc())
        .limit(limit)
    ).all()
    return [
        {
            "key_id": row.key_id,
            "status": row.status,
            "created_at": row.created_at,
        }
        for row in rows
    ]
