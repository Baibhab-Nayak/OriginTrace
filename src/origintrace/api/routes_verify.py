"""Public verification and signing-key lookup endpoints."""

import json
import re
from typing import Any

from fastapi import APIRouter, Depends, File, Form, UploadFile
from sqlalchemy.orm import Session

from origintrace import keymanager
from origintrace.api.deps import get_session, get_settings_dep, rate_limit_ip
from origintrace.api.errors import ApiError
from origintrace.api.schemas import VerifyHashRequest
from origintrace.api.settings import Settings
from origintrace.api.uploads import hash_upload
from origintrace.api.verification import LIMITATIONS, verify_hash_with_history
from origintrace.db import queries, repository

router = APIRouter(
    tags=["verify"],
    dependencies=[Depends(rate_limit_ip("verify_ip"))],
)

_MAX_RECORD_FIELD_BYTES = 1024 * 1024
_KEY_ID_RE = re.compile(r"^[0-9a-f]{16}$")


@router.post("/verify")
def verify_uploaded_file(
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Hash an uploaded file in memory and verify it against stored records."""
    max_bytes = settings.max_upload_mb * 1024 * 1024
    file_hash = hash_upload(file, max_bytes)
    return verify_hash_with_history(
        session, file_hash, settings.public_registrant
    )


@router.post("/verify/hash")
def verify_submitted_hash(
    payload: VerifyHashRequest,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Verify a client-computed SHA-256 hex digest against stored records."""
    try:
        return verify_hash_with_history(
            session, payload.file_sha256, settings.public_registrant
        )
    except ValueError as exc:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        ) from exc


@router.post("/verify/record")
def verify_against_submitted_record(
    file: UploadFile = File(...),
    record: str = Form(...),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings_dep),
) -> dict[str, Any]:
    """Verify an uploaded file against a downloaded provenance envelope."""
    if len(record.encode("utf-8")) > _MAX_RECORD_FIELD_BYTES:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        )
    try:
        envelope = json.loads(record)
    except json.JSONDecodeError as exc:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        ) from exc
    if not isinstance(envelope, dict):
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        )

    max_bytes = settings.max_upload_mb * 1024 * 1024
    file_hash = hash_upload(file, max_bytes)
    result, key_status = keymanager.verify_stored_envelope(
        session, envelope, file_hash
    )
    return {
        "outcome": result.outcome,
        "file_sha256": file_hash,
        "key_status": key_status,
        "result": result.to_dict(),
        "messages": [
            *result.messages,
            "The record's signature was checked against the public key "
            "registered on this server. The record's version history was not "
            "checked here; use verify without a record for that.",
        ],
        "limitations": list(LIMITATIONS),
    }


@router.get("/keys")
def list_public_keys(session: Session = Depends(get_session)) -> dict[str, Any]:
    """Return metadata for registered public signing keys (no PEMs)."""
    rows = queries.list_signing_keys(session)
    return {
        "keys": [
            {
                "key_id": row["key_id"],
                "algorithm": "Ed25519",
                "status": row["status"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
    }


@router.get("/keys/{key_id}")
def get_public_key(
    key_id: str, session: Session = Depends(get_session)
) -> dict[str, Any]:
    """Return a registered public signing key by its 16-char hex ID."""
    if not _KEY_ID_RE.fullmatch(key_id):
        raise ApiError(
            status_code=404, code="not_found", message="Key not found."
        )
    row = repository.get_signing_key(session, key_id)
    if row is None:
        raise ApiError(
            status_code=404, code="not_found", message="Key not found."
        )
    return {
        "key_id": row["key_id"],
        "algorithm": "Ed25519",
        "status": row["status"],
        "public_key_pem": row["public_key_pem"],
        "created_at": row["created_at"],
    }
