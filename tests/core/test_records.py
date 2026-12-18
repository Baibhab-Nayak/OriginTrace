"""Tests for provenance record construction and signing."""

import copy
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PIL import Image

from origintrace.core.canonical import canonical_json_bytes
from origintrace.core.hashing import sha256_file
from origintrace.core.metadata import UnsupportedImageError
from origintrace.core.records import (
    SCHEMA_VERSION,
    build_record,
    compute_record_hash,
    create_signed_record,
    sign_record,
)
from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    verify,
)

EXPECTED_RECORD_KEYS = {
    "schema_version",
    "record_id",
    "file_sha256",
    "file_size",
    "mime_type",
    "registered_at",
    "registered_by",
    "metadata",
    "relationship",
    "parent_record_id",
    "parent_record_hash",
    "declared_note",
}
EXPECTED_ENVELOPE_KEYS = {"record", "record_hash", "signature", "public_key_id"}


def _make_png(path: Path, color: tuple[int, int, int] = (10, 20, 30)) -> Path:
    Image.new("RGB", (32, 24), color=color).save(path, format="PNG")
    return path


def test_build_record_fields_and_types(tmp_path: Path) -> None:
    """Verify record has exact 12 keys, valid uuid4, and accurate file fields."""
    img = _make_png(tmp_path / "photo.png")
    record = build_record(img, "alice")

    assert set(record.keys()) == EXPECTED_RECORD_KEYS
    assert record["schema_version"] == SCHEMA_VERSION
    assert record["file_sha256"] == sha256_file(img)
    assert record["file_size"] == os.path.getsize(img)
    assert record["mime_type"] == "image/png"
    assert record["registered_by"] == "alice"
    assert record["relationship"] == "original"
    assert record["parent_record_id"] is None
    assert record["parent_record_hash"] is None
    assert record["declared_note"] is None

    parsed = uuid.UUID(record["record_id"])
    assert parsed.version == 4
    assert str(parsed) == record["record_id"]


def test_build_record_custom_record_id_and_timestamps(tmp_path: Path) -> None:
    """Verify custom record_id, UTC conversion, and naive datetime rejection."""
    img = _make_png(tmp_path / "photo.png")
    tz_plus_5 = timezone(timedelta(hours=5, minutes=30))
    local_dt = datetime(2026, 12, 14, 16, 0, 45, 123456, tzinfo=tz_plus_5)

    record = build_record(img, "alice", record_id="custom-id-123", now=local_dt)

    assert record["record_id"] == "custom-id-123"
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", record["registered_at"])
    assert record["registered_at"] == "2026-12-14T10:30:45Z"

    naive_dt = datetime(2026, 12, 14, 10, 30, 0)
    with pytest.raises(ValueError):
        build_record(img, "alice", now=naive_dt)


@pytest.mark.parametrize("bad_user", ["", "   ", "\t\n", "a" * 201])
def test_build_record_invalid_registered_by(tmp_path: Path, bad_user: str) -> None:
    """Verify empty, whitespace-only, or >200-char registered_by raises ValueError."""
    img = _make_png(tmp_path / "photo.png")
    with pytest.raises(ValueError):
        build_record(img, bad_user)


def test_build_record_relationship_and_parent_rules(tmp_path: Path) -> None:
    """Verify relationship validation and parent_envelope requirements."""
    parent_img = _make_png(tmp_path / "parent.png", color=(1, 2, 3))
    child_img = _make_png(tmp_path / "child.png", color=(4, 5, 6))
    key = generate_private_key()
    parent_env = create_signed_record(parent_img, key, "creator")
    parent_snapshot = copy.deepcopy(parent_env)

    with pytest.raises(ValueError):
        build_record(child_img, "editor", relationship="unknown_rel")

    with pytest.raises(ValueError):
        build_record(
            child_img, "editor", relationship="original", parent_envelope=parent_env
        )

    with pytest.raises(ValueError):
        build_record(child_img, "editor", relationship="edit", parent_envelope=None)

    child_record = build_record(
        child_img, "editor", relationship="edit", parent_envelope=parent_env
    )
    assert child_record["parent_record_id"] == parent_env["record"]["record_id"]
    assert child_record["parent_record_hash"] == parent_env["record_hash"]
    assert parent_env == parent_snapshot


@pytest.mark.parametrize(
    "bad_parent",
    [
        "not-a-dict",
        {},
        {"record": {"record_id": "abc"}},
        {"record_hash": "deadbeef"},
        {"record_hash": 123, "record": {"record_id": "abc"}},
        {"record_hash": "deadbeef", "record": "not-a-dict"},
        {"record_hash": "deadbeef", "record": {"record_id": 123}},
    ],
)
def test_build_record_malformed_parent_envelope(
    tmp_path: Path, bad_parent: object
) -> None:
    """Verify malformed parent_envelope raises ValueError."""
    img = _make_png(tmp_path / "child.png")
    with pytest.raises(ValueError):
        build_record(
            img,
            "editor",
            relationship="edit",
            parent_envelope=bad_parent,  # type: ignore[arg-type]
        )


def test_build_record_note_validation(tmp_path: Path) -> None:
    """Verify note length limit and None handling."""
    img = _make_png(tmp_path / "note.png")
    ok = build_record(img, "alice", note="a" * 500)
    assert ok["declared_note"] == "a" * 500

    with pytest.raises(ValueError):
        build_record(img, "alice", note="a" * 501)


def test_gps_coordinates_excluded_from_envelope(tmp_path: Path) -> None:
    """Verify GPS EXIF coordinates never appear in serialized envelope."""
    jpg_path = tmp_path / "gps.jpg"
    exif = Image.Exif()
    exif[0x010F] = "TestCam"
    exif[0x8825] = {
        1: "N",
        2: (12.0, 34.0, 56.0),
        3: "E",
        4: (78.0, 9.0, 10.0),
    }
    Image.new("RGB", (24, 24)).save(jpg_path, format="JPEG", exif=exif)

    key = generate_private_key()
    envelope = create_signed_record(jpg_path, key, "photographer")
    serialized = json.dumps(envelope, allow_nan=False)

    assert envelope["record"]["metadata"]["has_gps"] is True
    for coord in ("12.0", "34.0", "56.0", "78.0"):
        assert coord not in serialized


def test_sign_record_and_determinism(tmp_path: Path) -> None:
    """Verify envelope structure, signature validity, and determinism."""
    img = _make_png(tmp_path / "signed.png")
    key = generate_private_key()
    fixed_now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    env1 = create_signed_record(
        img, key, "alice", record_id="fixed-id", now=fixed_now
    )
    env2 = create_signed_record(
        img, key, "alice", record_id="fixed-id", now=fixed_now
    )

    assert set(env1.keys()) == EXPECTED_ENVELOPE_KEYS
    assert env1 == env2
    assert env1["record_hash"] == compute_record_hash(env1["record"])
    assert env1["public_key_id"] == key_id_for_public_key(key.public_key())
    assert verify(
        key.public_key(),
        canonical_json_bytes(env1["record"]),
        env1["signature"],
    )

    direct_env = sign_record(env1["record"], key)
    assert direct_env == env1


def test_envelope_json_round_trip_with_reordered_keys(tmp_path: Path) -> None:
    """Verify envelope signature remains valid after JSON round-trip reordering."""
    img = _make_png(tmp_path / "roundtrip.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    dumped = json.dumps(envelope, allow_nan=False)
    reloaded = json.loads(dumped)
    reordered_record = dict(reversed(list(reloaded["record"].items())))

    assert verify(
        key.public_key(),
        canonical_json_bytes(reordered_record),
        reloaded["signature"],
    )


def test_unsupported_and_missing_files(tmp_path: Path) -> None:
    """Verify UnsupportedImageError and FileNotFoundError propagate."""
    fake_png = tmp_path / "photo.png"
    fake_png.write_text("not an image", encoding="utf-8")

    with pytest.raises(UnsupportedImageError):
        build_record(fake_png, "alice")

    with pytest.raises(FileNotFoundError):
        build_record(tmp_path / "missing.png", "alice")
