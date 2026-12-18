"""SHA-256 fingerprinting utilities for bytes, streams, and files."""

import hashlib
import os
from pathlib import Path
from typing import BinaryIO

DEFAULT_CHUNK_SIZE = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of data as a lowercase 64-character hex string."""
    return hashlib.sha256(data).hexdigest()


def sha256_stream(stream: BinaryIO, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Read a binary stream in chunks and return its lowercase hex SHA-256 digest."""
    if (
        isinstance(chunk_size, bool)
        or not isinstance(chunk_size, int)
        or chunk_size <= 0
    ):
        raise ValueError("chunk_size must be a positive integer")

    digest = hashlib.sha256()
    while chunk := stream.read(chunk_size):
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(
    path: str | os.PathLike[str], chunk_size: int = DEFAULT_CHUNK_SIZE
) -> str:
    """Open a file in binary mode and return its lowercase hex SHA-256 digest."""
    with Path(path).open("rb") as stream:
        return sha256_stream(stream, chunk_size=chunk_size)
