"""High-level registration and verification service layer."""

import os
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from origintrace.core.hashing import sha256_file
from origintrace.core.records import create_signed_record
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    OUTCOME_NO_MATCH,
    verify_hash_against_envelope,
)
from origintrace.db import repository
from origintrace.keymanager import (
    KeyRetiredError,
    Signer,
    UnknownKeyError,
    verify_stored_envelope,
)

_HEX_CHARS = frozenset("0123456789abcdef")


class ServiceError(Exception):
    """Base exception for OriginTrace service-layer errors."""


class RegistrationError(ServiceError):
    """Raised when an internal consistency check fails during registration."""


def _normalize_sha256(file_sha256: str) -> str:
    if not isinstance(file_sha256, str):
        raise ValueError("file_sha256 must be a 64-character hex string")
    normalized = file_sha256.lower()
    if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
        raise ValueError("file_sha256 must be a 64-character hex string")
    return normalized


def register_file(
    session: Session,
    signer: Signer,
    user_id: int,
    file_path: str | os.PathLike[str],
    registered_by: str,
    *,
    note: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Register an image file, sign its provenance record, and persist it."""
    key_row = repository.get_signing_key(session, signer.key_id)
    if key_row is None:
        raise UnknownKeyError(
            f"Signing key {signer.key_id} is not registered in the database."
        )
    if key_row["status"] == "retired":
        raise KeyRetiredError(f"Signing key {signer.key_id} is retired.")

    envelope = create_signed_record(
        file_path,
        signer.private_key,
        registered_by,
        relationship="original",
        note=note,
        now=now,
    )

    self_check = verify_hash_against_envelope(
        envelope["record"]["file_sha256"],
        envelope,
        signer.private_key.public_key(),
    )
    if self_check.outcome != OUTCOME_EXACT_MATCH:
        raise RegistrationError(
            "Internal self-check failed for newly created provenance record."
        )

    record_id = repository.save_envelope(session, user_id, envelope)
    return {
        "record_id": record_id,
        "file_sha256": envelope["record"]["file_sha256"],
        "key_id": signer.key_id,
        "envelope": envelope,
    }


def verify_file_hash(session: Session, file_sha256: str) -> dict[str, Any]:
    """Verify a SHA-256 hex digest against all stored provenance records."""
    normalized_hash = _normalize_sha256(file_sha256)
    envelopes = repository.find_envelopes_by_file_hash(session, normalized_hash)

    matches: list[dict[str, Any]] = []
    first_exact_record_id: str | None = None

    for envelope in envelopes:
        result, key_status = verify_stored_envelope(
            session, envelope, normalized_hash
        )
        is_exact = result.outcome == OUTCOME_EXACT_MATCH
        if is_exact and first_exact_record_id is None:
            first_exact_record_id = result.record_id

        record = envelope.get("record") if isinstance(envelope, dict) else None
        registered_by = (
            record.get("registered_by")
            if is_exact and isinstance(record, dict)
            else None
        )
        registered_at = (
            record.get("registered_at")
            if is_exact and isinstance(record, dict)
            else None
        )
        matches.append(
            {
                "record_id": result.record_id,
                "registered_by": registered_by,
                "registered_at": registered_at,
                "key_status": key_status,
                "result": result.to_dict(),
            }
        )

    if first_exact_record_id is not None:
        outcome = OUTCOME_EXACT_MATCH
        messages = [
            "One or more trusted provenance records match this file's "
            "fingerprint. This does not confirm that the image content is "
            "truthful or authentic."
        ]
    elif not envelopes:
        outcome = OUTCOME_NO_MATCH
        messages = [
            "No registered record has this fingerprint. That does not mean "
            "the file is fake; it may never have been registered."
        ]
    else:
        outcome = OUTCOME_INSUFFICIENT
        messages = [
            "Records with this fingerprint exist, but none could be trusted."
        ]

    repository.log_verification(
        session, normalized_hash, first_exact_record_id, outcome
    )
    return {
        "outcome": outcome,
        "file_sha256": normalized_hash,
        "matches": matches,
        "messages": messages,
    }


def verify_file(
    session: Session, file_path: str | os.PathLike[str]
) -> dict[str, Any]:
    """Hash file_path and verify it against stored provenance records."""
    return verify_file_hash(session, sha256_file(file_path))
