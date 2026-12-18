"""Authenticated endpoints for registering and inspecting provenance records."""

import tempfile
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import JSONResponse, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from origintrace import bundle, keymanager, service, versions
from origintrace.api.deps import (
    clear_signer,
    get_current_user,
    get_session,
    get_settings_dep,
    get_signer,
    rate_limit_user,
)
from origintrace.api.errors import ApiError
from origintrace.api.settings import Settings
from origintrace.api.uploads import save_upload_to_temp
from origintrace.api.validation import clean_label
from origintrace.core.metadata import UnsupportedImageError
from origintrace.core.records import RELATIONSHIPS
from origintrace.db import queries, repository
from origintrace.db.repository import (
    DuplicateRecordError,
    ParentNotFoundError,
    UserNotFoundError,
)
from origintrace.keymanager import (
    KeyIntegrityError,
    KeyRetiredError,
    Signer,
    UnknownKeyError,
)
from origintrace.versions import RecordNotFoundError, VersionError

router = APIRouter(tags=["records"])


def _temp_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as tmp:
        yield Path(tmp)


def _not_found() -> ApiError:
    return ApiError(
        status_code=404, code="not_found", message="Record not found."
    )


def _is_valid_uuid(value: str) -> bool:
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return str(parsed) == value.lower()


def _map_domain_error(request: Request, exc: Exception) -> ApiError:
    if isinstance(exc, UnsupportedImageError):
        return ApiError(
            status_code=415,
            code="unsupported_media_type",
            message="Only JPEG, PNG and WebP images can be registered.",
        )
    if isinstance(exc, (DuplicateRecordError, IntegrityError)):
        return ApiError(
            status_code=409,
            code="duplicate_record",
            message="You have already registered a file with identical contents.",
        )
    if isinstance(exc, (ParentNotFoundError, RecordNotFoundError)):
        return _not_found()
    if isinstance(exc, UserNotFoundError):
        return ApiError(
            status_code=401,
            code="unauthorized",
            message="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if isinstance(exc, VersionError):
        return ApiError(
            status_code=409,
            code="version_conflict",
            message=(
                "This record's history could not be extended. "
                "Its recorded history may have failed verification."
            ),
        )
    if isinstance(exc, (UnknownKeyError, KeyRetiredError, KeyIntegrityError)):
        clear_signer(request)
        return ApiError(
            status_code=503,
            code="signing_unavailable",
            message="The server's signing key is not available.",
        )
    if isinstance(exc, ValueError):
        return ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        )
    raise exc


@router.post(
    "/records",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_user("records_user"))],
)
def register_record(
    request: Request,
    file: UploadFile = File(...),
    registered_by: str = Form(...),
    note: str | None = Form(default=None),
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings_dep),
    signer: Signer = Depends(get_signer),
    temp_dir: Path = Depends(_temp_dir),
) -> dict[str, Any]:
    """Register an image file and return its signed provenance envelope."""
    cleaned_by = clean_label(
        registered_by, field="registered_by", max_length=200, min_length=1
    )
    cleaned_note: str | None = None
    if note is not None:
        raw_note = clean_label(
            note,
            field="note",
            max_length=500,
            min_length=0,
            allow_newlines=True,
        )
        cleaned_note = raw_note if raw_note else None

    max_bytes = settings.max_upload_mb * 1024 * 1024
    temp_path, _size = save_upload_to_temp(file, temp_dir, max_bytes)
    try:
        return service.register_file(
            session,
            signer,
            current_user["id"],
            temp_path,
            cleaned_by,
            note=cleaned_note,
        )
    except (
        UnsupportedImageError,
        DuplicateRecordError,
        IntegrityError,
        ParentNotFoundError,
        RecordNotFoundError,
        UserNotFoundError,
        VersionError,
        keymanager.UnknownKeyError,
        keymanager.KeyRetiredError,
        keymanager.KeyIntegrityError,
        ValueError,
    ) as exc:
        raise _map_domain_error(request, exc) from exc


@router.post(
    "/records/{record_id}/versions",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_user("records_user"))],
)
def register_record_version(
    request: Request,
    record_id: str,
    file: UploadFile = File(...),
    registered_by: str = Form(...),
    relationship: str = Form(...),
    note: str | None = Form(default=None),
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings_dep),
    signer: Signer = Depends(get_signer),
    temp_dir: Path = Depends(_temp_dir),
) -> dict[str, Any]:
    """Register a derived version extending an existing user record."""
    if (
        not _is_valid_uuid(record_id)
        or queries.get_record_owner(session, record_id) != current_user["id"]
    ):
        raise _not_found()

    if relationship not in RELATIONSHIPS or relationship == "original":
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        )

    cleaned_by = clean_label(
        registered_by, field="registered_by", max_length=200, min_length=1
    )
    cleaned_note: str | None = None
    if note is not None:
        raw_note = clean_label(
            note,
            field="note",
            max_length=500,
            min_length=0,
            allow_newlines=True,
        )
        cleaned_note = raw_note if raw_note else None

    max_bytes = settings.max_upload_mb * 1024 * 1024
    temp_path, _size = save_upload_to_temp(file, temp_dir, max_bytes)
    try:
        return versions.register_version(
            session,
            signer,
            current_user["id"],
            record_id,
            temp_path,
            cleaned_by,
            relationship=relationship,
            note=cleaned_note,
        )
    except (
        UnsupportedImageError,
        DuplicateRecordError,
        IntegrityError,
        ParentNotFoundError,
        RecordNotFoundError,
        UserNotFoundError,
        VersionError,
        keymanager.UnknownKeyError,
        keymanager.KeyRetiredError,
        keymanager.KeyIntegrityError,
        ValueError,
    ) as exc:
        raise _map_domain_error(request, exc) from exc


@router.get("/records/{record_id}")
def get_record(
    record_id: str,
    download: bool = Query(default=False),
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Any:
    """Return a user's own provenance envelope (optionally as attachment)."""
    if (
        not _is_valid_uuid(record_id)
        or queries.get_record_owner(session, record_id) != current_user["id"]
    ):
        raise _not_found()

    envelope = repository.get_envelope(session, record_id)
    if envelope is None:
        raise _not_found()

    if download:
        return JSONResponse(
            content=envelope,
            headers={
                "Content-Disposition": (
                    f'attachment; filename="{record_id}.origintrace.json"'
                )
            },
        )
    return envelope


@router.get("/records/{record_id}/history")
def get_record_history(
    record_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """Verify and return the version history chain for a user's record."""
    if (
        not _is_valid_uuid(record_id)
        or queries.get_record_owner(session, record_id) != current_user["id"]
    ):
        raise _not_found()

    return versions.verify_record_chain(session, record_id).to_dict()


@router.get(
    "/records/{record_id}/bundle",
    dependencies=[Depends(rate_limit_user("records_user"))],
)
def download_record_bundle(
    record_id: str,
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> Response:
    """Download a deterministic zip bundle of the record's history chain."""
    if (
        not _is_valid_uuid(record_id)
        or queries.get_record_owner(session, record_id) != current_user["id"]
    ):
        raise _not_found()

    try:
        zip_bytes = bundle.build_chain_bundle(session, record_id)
    except versions.RecordNotFoundError as exc:
        raise _not_found() from exc
    except versions.ChainError as exc:
        raise ApiError(
            status_code=409,
            code="conflict",
            message="Version history could not be bundled.",
        ) from exc

    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{record_id}.chain.zip"'
            )
        },
    )


@router.get("/me/records")
def list_my_records(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None),
    relationship: str | None = Query(default=None),
    current_user: dict[str, Any] = Depends(get_current_user),
    session: Session = Depends(get_session),
) -> dict[str, Any]:
    """List paginated provenance record summaries for the current user."""
    user_id = current_user["id"]
    clean_q = q.strip() if q is not None else None
    if clean_q == "":
        clean_q = None
    clean_rel = relationship.strip() if relationship is not None else None
    if clean_rel == "":
        clean_rel = None

    try:
        total = queries.count_record_summaries(
            session,
            user_id,
            file_sha256_prefix=clean_q,
            relationship=clean_rel,
        )
        items = queries.list_record_summaries(
            session,
            user_id,
            limit,
            offset,
            file_sha256_prefix=clean_q,
            relationship=clean_rel,
        )
    except ValueError as exc:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The request was invalid.",
        ) from exc

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items,
    }
