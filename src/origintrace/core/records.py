"""Provenance record construction and signing."""

import os
import uuid
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from origintrace.core.canonical import canonical_json_bytes
from origintrace.core.hashing import sha256_bytes, sha256_file
from origintrace.core.metadata import extract_image_metadata
from origintrace.core.signing import key_id_for_public_key, sign

SCHEMA_VERSION = 1
RELATIONSHIPS = (
    "original",
    "edit",
    "crop",
    "resize",
    "composite",
    "ai_edit",
    "other",
)

_MAX_REGISTERED_BY_LEN = 200
_MAX_NOTE_LEN = 500


def compute_record_hash(record: dict[str, Any]) -> str:
    """Compute the SHA-256 hex digest of a record's canonical JSON bytes."""
    return sha256_bytes(canonical_json_bytes(record))


def _validate_registered_by(registered_by: str) -> str:
    if not isinstance(registered_by, str):
        raise ValueError("registered_by must be a string")
    stripped = registered_by.strip()
    if not stripped:
        raise ValueError("registered_by must be a non-empty string")
    if len(stripped) > _MAX_REGISTERED_BY_LEN:
        raise ValueError(
            f"registered_by must be at most {_MAX_REGISTERED_BY_LEN} characters"
        )
    return stripped


def _validate_parent_envelope(
    relationship: str, parent_envelope: dict[str, Any] | None
) -> tuple[str | None, str | None]:
    if relationship == "original":
        if parent_envelope is not None:
            raise ValueError("original relationship cannot have a parent_envelope")
        return None, None

    if parent_envelope is None:
        raise ValueError(
            f"relationship '{relationship}' requires a parent_envelope"
        )
    if not isinstance(parent_envelope, dict):
        raise ValueError("parent_envelope must be a dict")

    parent_hash = parent_envelope.get("record_hash")
    parent_record = parent_envelope.get("record")
    if not isinstance(parent_hash, str) or not parent_hash:
        raise ValueError("parent_envelope.record_hash must be a non-empty string")
    if not isinstance(parent_record, dict):
        raise ValueError("parent_envelope.record must be a dict")

    parent_id = parent_record.get("record_id")
    if not isinstance(parent_id, str) or not parent_id:
        raise ValueError(
            "parent_envelope.record.record_id must be a non-empty string"
        )
    return parent_id, parent_hash


def _format_utc_timestamp(now: datetime | None) -> str:
    if now is None:
        utc_dt = datetime.now(timezone.utc)
    else:
        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime")
        utc_dt = now.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_record(
    file_path: str | os.PathLike[str],
    registered_by: str,
    *,
    relationship: str = "original",
    parent_envelope: dict[str, Any] | None = None,
    note: str | None = None,
    record_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build an unsigned provenance record dict for an image file."""
    clean_registered_by = _validate_registered_by(registered_by)

    if relationship not in RELATIONSHIPS:
        raise ValueError(f"relationship must be one of {RELATIONSHIPS}")

    parent_record_id, parent_record_hash = _validate_parent_envelope(
        relationship, parent_envelope
    )

    if note is not None:
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        if len(note) > _MAX_NOTE_LEN:
            raise ValueError(f"note must be at most {_MAX_NOTE_LEN} characters")

    if record_id is not None:
        if not isinstance(record_id, str) or not record_id:
            raise ValueError("record_id must be a non-empty string")
        resolved_record_id = record_id
    else:
        resolved_record_id = str(uuid.uuid4())

    registered_at = _format_utc_timestamp(now)

    metadata = extract_image_metadata(file_path)
    file_sha256 = sha256_file(file_path)
    file_size = os.path.getsize(file_path)

    return {
        "schema_version": SCHEMA_VERSION,
        "record_id": resolved_record_id,
        "file_sha256": file_sha256,
        "file_size": file_size,
        "mime_type": metadata["mime_type"],
        "registered_at": registered_at,
        "registered_by": clean_registered_by,
        "metadata": metadata,
        "relationship": relationship,
        "parent_record_id": parent_record_id,
        "parent_record_hash": parent_record_hash,
        "declared_note": note,
    }


def sign_record(
    record: dict[str, Any], private_key: Ed25519PrivateKey
) -> dict[str, Any]:
    """Wrap a provenance record in a signed envelope."""
    canonical_bytes = canonical_json_bytes(record)
    return {
        "record": record,
        "record_hash": sha256_bytes(canonical_bytes),
        "signature": sign(private_key, canonical_bytes),
        "public_key_id": key_id_for_public_key(private_key.public_key()),
    }


def create_signed_record(
    file_path: str | os.PathLike[str],
    private_key: Ed25519PrivateKey,
    registered_by: str,
    **kwargs: Any,
) -> dict[str, Any]:
    """Build a provenance record for file_path and sign it with private_key."""
    record = build_record(file_path, registered_by, **kwargs)
    return sign_record(record, private_key)
