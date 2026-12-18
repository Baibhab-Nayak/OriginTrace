"""Safe upload handling using random filenames and bounded streaming."""

import secrets
from pathlib import Path
from typing import BinaryIO

from fastapi import UploadFile

from origintrace.api.errors import ApiError, payload_too_large_error
from origintrace.core.hashing import DEFAULT_CHUNK_SIZE, sha256_stream


class _BoundedBinaryStream:
    """Wrap a binary stream to enforce max_bytes while streaming."""

    def __init__(self, inner: BinaryIO, max_bytes: int) -> None:
        self._inner = inner
        self._max_bytes = max_bytes
        self.total = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._inner.read(size)
        self.total += len(chunk)
        if self.total > self._max_bytes:
            raise payload_too_large_error()
        return chunk


def save_upload_to_temp(
    upload: UploadFile, directory: Path, max_bytes: int
) -> tuple[Path, int]:
    """Stream an UploadFile to a random-named temp file with size checks."""
    target = directory / secrets.token_hex(16)
    total = 0

    try:
        with target.open("wb") as handle:
            while chunk := upload.file.read(DEFAULT_CHUNK_SIZE):
                total += len(chunk)
                if total > max_bytes:
                    raise payload_too_large_error()
                handle.write(chunk)
    except BaseException:
        if target.exists():
            target.unlink(missing_ok=True)
        raise

    if total == 0:
        target.unlink(missing_ok=True)
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The uploaded file is empty.",
        )

    return target, total


def hash_upload(upload: UploadFile, max_bytes: int) -> str:
    """Compute SHA-256 of an UploadFile without writing it to disk."""
    bounded = _BoundedBinaryStream(upload.file, max_bytes)
    digest = sha256_stream(bounded)  # type: ignore[arg-type]
    if bounded.total == 0:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message="The uploaded file is empty.",
        )
    return digest
