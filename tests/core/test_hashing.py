"""Tests for SHA-256 fingerprinting utilities."""

import io
from pathlib import Path

import pytest

from origintrace.core.hashing import (
    DEFAULT_CHUNK_SIZE,
    sha256_bytes,
    sha256_file,
    sha256_stream,
)

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
HELLO_WORLD_SHA256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"", EMPTY_SHA256),
        (b"abc", ABC_SHA256),
        (b"hello world", HELLO_WORLD_SHA256),
    ],
)
def test_sha256_bytes_known_vectors(data: bytes, expected: str) -> None:
    """Verify sha256_bytes against standard SHA-256 test vectors."""
    result = sha256_bytes(data)
    assert result == expected
    assert len(result) == 64
    assert result == result.lower()
    assert all(c in "0123456789abcdef" for c in result)


def test_sha256_file_matches_sha256_bytes(tmp_path: Path) -> None:
    """Verify sha256_file matches sha256_bytes for identical content."""
    payload = b"OriginTrace test payload\n\x00\xff"
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(payload)

    assert sha256_file(file_path) == sha256_bytes(payload)
    assert sha256_file(str(file_path)) == sha256_bytes(payload)


def test_sha256_file_deterministic(tmp_path: Path) -> None:
    """Verify hashing the same file twice produces identical digests."""
    file_path = tmp_path / "repeat.bin"
    file_path.write_bytes(b"deterministic content")

    first = sha256_file(file_path)
    second = sha256_file(file_path)
    assert first == second


def test_sha256_file_single_byte_change(tmp_path: Path) -> None:
    """Verify modifying one byte changes the resulting digest."""
    original = bytearray(b"A" * 256)
    modified = bytearray(original)
    modified[128] = ord("B")

    file_a = tmp_path / "a.bin"
    file_b = tmp_path / "b.bin"
    file_a.write_bytes(bytes(original))
    file_b.write_bytes(bytes(modified))

    assert sha256_file(file_a) != sha256_file(file_b)


def test_sha256_file_larger_than_and_exact_multiple_of_chunk_size(
    tmp_path: Path,
) -> None:
    """Verify files larger than and exact multiples of chunk_size hash correctly."""
    large_data = bytes(range(256)) * 20  # 5120 bytes (exact multiple of 1024)
    non_multiple_data = large_data + b"xyz"  # 5123 bytes

    exact_file = tmp_path / "exact.bin"
    larger_file = tmp_path / "larger.bin"
    exact_file.write_bytes(large_data)
    larger_file.write_bytes(non_multiple_data)

    assert sha256_file(exact_file, chunk_size=1024) == sha256_bytes(large_data)
    assert sha256_file(larger_file, chunk_size=1024) == sha256_bytes(
        non_multiple_data
    )


@pytest.mark.parametrize("chunk_size", [1, 7, 1024, DEFAULT_CHUNK_SIZE])
def test_sha256_file_across_chunk_sizes(tmp_path: Path, chunk_size: int) -> None:
    """Verify identical digests across different chunk sizes."""
    payload = b"0123456789abcdef" * 300
    file_path = tmp_path / "chunked.bin"
    file_path.write_bytes(payload)

    assert sha256_file(file_path, chunk_size=chunk_size) == sha256_bytes(payload)


def test_sha256_empty_file(tmp_path: Path) -> None:
    """Verify an empty file hashes to the known empty SHA-256 digest."""
    empty_file = tmp_path / "empty.bin"
    empty_file.write_bytes(b"")

    assert sha256_file(empty_file) == EMPTY_SHA256


def test_sha256_stream_does_not_close_bytesio() -> None:
    """Verify sha256_stream works on BytesIO and leaves the stream open."""
    stream = io.BytesIO(b"hello world")
    digest = sha256_stream(stream, chunk_size=4)

    assert digest == HELLO_WORLD_SHA256
    assert not stream.closed


@pytest.mark.parametrize("bad_chunk_size", [0, -1, -1024])
def test_sha256_stream_invalid_chunk_size(bad_chunk_size: int) -> None:
    """Verify non-positive chunk_size raises ValueError."""
    stream = io.BytesIO(b"abc")
    with pytest.raises(ValueError):
        sha256_stream(stream, chunk_size=bad_chunk_size)


def test_sha256_file_missing_path(tmp_path: Path) -> None:
    """Verify missing file raises FileNotFoundError."""
    missing = tmp_path / "does_not_exist.bin"
    with pytest.raises(FileNotFoundError):
        sha256_file(missing)


def test_sha256_file_directory_raises(tmp_path: Path) -> None:
    """Verify passing a directory raises IsADirectoryError or PermissionError."""
    with pytest.raises((IsADirectoryError, PermissionError)):
        sha256_file(tmp_path)
