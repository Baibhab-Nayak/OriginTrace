"""Tests for the OriginTrace registration and verification service."""

import json
from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import func, select, text

from origintrace.core.hashing import sha256_file
from origintrace.core.metadata import UnsupportedImageError
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    OUTCOME_NO_MATCH,
)
from origintrace.db import migrate, repository
from origintrace.db.models import ProvenanceRecord, VerificationLog
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)
from origintrace.keymanager import (
    KeyRetiredError,
    Signer,
    UnknownKeyError,
    load_signer,
    rotate_signing_key,
)
from origintrace.service import register_file, verify_file, verify_file_hash


def _make_png(path: Path, color: tuple[int, int, int] = (10, 20, 30)) -> Path:
    Image.new("RGB", (24, 24), color=color).save(path, format="PNG")
    return path


def _setup_migrated_db(tmp_path: Path) -> str:
    db_url = f"sqlite:///{(tmp_path / 'service.db').as_posix()}"
    migrate.upgrade_to_head(db_url)
    return db_url


def test_register_persistence_and_multi_user(tmp_path: Path) -> None:
    """Verify registration, persistence across engines, and multi-user matches."""
    db_url = _setup_migrated_db(tmp_path)
    key_path = tmp_path / "keys" / "signing.pem"
    write_private_key_file(key_path, generate_private_key())

    img = _make_png(tmp_path / "photo.png")
    engine1 = create_db_engine(db_url)
    factory1 = make_session_factory(engine1)

    with session_scope(factory1) as s:
        u1 = repository.create_user(s, "u1@example.com", "pw1")
        u2 = repository.create_user(s, "u2@example.com", "pw2")
        signer = load_signer(s, key_path)
        reg = register_file(s, signer, u1, img, "alice")
        assert set(reg.keys()) == {
            "record_id",
            "file_sha256",
            "key_id",
            "envelope",
        }
        assert reg["file_sha256"] == sha256_file(img)
        assert repository.get_envelope(s, reg["record_id"]) == reg["envelope"]

    with pytest.raises(repository.DuplicateRecordError):
        with session_scope(factory1) as s:
            signer = load_signer(s, key_path)
            register_file(s, signer, u1, img, "alice")

    with session_scope(factory1) as s:
        signer = load_signer(s, key_path)
        register_file(s, signer, u2, img, "bob")

    engine1.dispose()

    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        res = verify_file(s, img)
        assert res["outcome"] == OUTCOME_EXACT_MATCH
        assert len(res["matches"]) == 2
        assert res["matches"][0]["registered_by"] == "alice"
        assert "does not confirm" in " ".join(res["messages"]).lower()
        json.dumps(res, allow_nan=False)

    engine2.dispose()


def test_verify_no_match_and_stored_row_tampering(tmp_path: Path) -> None:
    """Verify 1-byte change, unregistered file, and DB row/signature tampering."""
    db_url = _setup_migrated_db(tmp_path)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())

    img = _make_png(tmp_path / "orig.png")
    changed = tmp_path / "changed.png"
    changed.write_bytes(img.read_bytes() + b"\x00")
    unregistered = _make_png(tmp_path / "other.png", color=(99, 88, 77))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        uid = repository.create_user(s, "u@example.com", "pw")
        signer = load_signer(s, key_path)
        reg = register_file(s, signer, uid, img, "alice")
        rec_id = reg["record_id"]

    with session_scope(factory) as s:
        res_changed = verify_file(s, changed)
        assert res_changed["outcome"] == OUTCOME_NO_MATCH
        json.dumps(res_changed, allow_nan=False)

        res_unreg = verify_file(s, unregistered)
        assert res_unreg["outcome"] == OUTCOME_NO_MATCH
        assert "may never have been registered" in " ".join(
            res_unreg["messages"]
        )

        # Tamper stored record_json
        tampered_rec = dict(reg["envelope"]["record"])
        tampered_rec["registered_by"] = "mallory"
        s.execute(
            text("UPDATE records SET record_json = :rj WHERE record_id = :rid"),
            {"rj": json.dumps(tampered_rec), "rid": rec_id},
        )

    with session_scope(factory) as s:
        res_tamp = verify_file(s, img)
        assert res_tamp["outcome"] == OUTCOME_INSUFFICIENT
        assert res_tamp["matches"][0]["registered_by"] is None
        json.dumps(res_tamp, allow_nan=False)

        # Restore record_json and tamper signature column instead
        s.execute(
            text(
                "UPDATE records SET record_json = :rj, signature = 'AAAA' "
                "WHERE record_id = :rid"
            ),
            {"rj": json.dumps(reg["envelope"]["record"]), "rid": rec_id},
        )

    with session_scope(factory) as s:
        res_sig = verify_file(s, img)
        assert res_sig["outcome"] == OUTCOME_INSUFFICIENT

    engine.dispose()


def test_register_rejections_and_rollback(tmp_path: Path) -> None:
    """Verify error propagation, key checks, and rollback store nothing."""
    db_url = _setup_migrated_db(tmp_path)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    img = _make_png(tmp_path / "img.png")
    fake_png = tmp_path / "photo.png"
    fake_png.write_text("not an image", encoding="utf-8")

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        uid = repository.create_user(s, "u@example.com", "pw")
        signer = load_signer(s, key_path)

    with pytest.raises(repository.UserNotFoundError):
        with session_scope(factory) as s:
            register_file(s, signer, 9999, img, "alice")

    with pytest.raises(UnsupportedImageError):
        with session_scope(factory) as s:
            register_file(s, signer, uid, fake_png, "alice")

    with pytest.raises(FileNotFoundError):
        with session_scope(factory) as s:
            register_file(s, signer, uid, tmp_path / "missing.png", "alice")

    with pytest.raises(ValueError):
        with session_scope(factory) as s:
            register_file(s, signer, uid, img, "")

    unregistered_signer = Signer(
        private_key=generate_private_key(), key_id="0000000000000000"
    )
    with pytest.raises(UnknownKeyError):
        with session_scope(factory) as s:
            register_file(s, unregistered_signer, uid, img, "alice")

    with session_scope(factory) as s:
        repository.retire_signing_key(s, signer.key_id)

    with pytest.raises(KeyRetiredError):
        with session_scope(factory) as s:
            register_file(s, signer, uid, img, "alice")

    # Un-retire for rollback test
    with session_scope(factory) as s:
        s.execute(
            text("UPDATE signing_keys SET status = 'active' WHERE key_id = :kid"),
            {"kid": signer.key_id},
        )

    with pytest.raises(RuntimeError):
        with session_scope(factory) as s:
            register_file(s, signer, uid, img, "alice")
            raise RuntimeError("rollback")

    with session_scope(factory) as s:
        assert s.scalar(select(func.count()).select_from(ProvenanceRecord)) == 0

    engine.dispose()


def test_rotation_logging_gps_privacy_and_hash_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify rotation, verification_logs privacy, GPS privacy, and hash checks."""
    db_url = _setup_migrated_db(tmp_path)
    key1_path = tmp_path / "key1.pem"
    key2_path = tmp_path / "key2.pem"
    write_private_key_file(key1_path, generate_private_key())

    img1 = _make_png(tmp_path / "img1.png", color=(1, 2, 3))
    img2 = _make_png(tmp_path / "img2.png", color=(4, 5, 6))
    gps_jpg = tmp_path / "gps.jpg"
    exif = Image.Exif()
    exif[0x010F] = "Cam"
    exif[0x8825] = {1: "N", 2: (12.0, 34.0, 56.0), 3: "E", 4: (78.0, 9.0, 10.0)}
    Image.new("RGB", (20, 20)).save(gps_jpg, format="JPEG", exif=exif)

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        uid = repository.create_user(s, "u@example.com", "pw")
        s1 = load_signer(s, key1_path)
        reg1 = register_file(s, s1, uid, img1, "alice")
        register_file(s, s1, uid, gps_jpg, "alice")
        rotate_signing_key(s, s1.key_id, key2_path)
        s2 = load_signer(s, key2_path)
        register_file(s, s2, uid, img2, "alice")

    with session_scope(factory) as s:
        res1 = verify_file(s, img1)
        assert res1["outcome"] == OUTCOME_EXACT_MATCH
        assert res1["matches"][0]["key_status"] == "retired"
        assert any(
            "retired key" in m.lower()
            for m in res1["matches"][0]["result"]["messages"]
        )

        res2 = verify_file_hash(s, sha256_file(img2).upper())
        assert res2["outcome"] == OUTCOME_EXACT_MATCH
        assert res2["matches"][0]["key_status"] == "active"

        res_gps = verify_file(s, gps_jpg)
        gps_row = s.scalar(
            select(ProvenanceRecord).where(
                ProvenanceRecord.file_sha256 == sha256_file(gps_jpg)
            )
        )
        assert gps_row is not None
        serialized_gps = json.dumps(res_gps, allow_nan=False)
        for coord in ("12.0", "34.0", "56.0", "78.0"):
            assert coord not in gps_row.record_json
            assert coord not in serialized_gps

        logs = s.scalars(select(VerificationLog)).all()
        assert len(logs) == 3
        assert logs[0].outcome == OUTCOME_EXACT_MATCH
        assert logs[0].matched_record_id == reg1["record_id"]
        for log_row in logs:
            assert str(tmp_path) not in log_row.submitted_sha256
            assert str(tmp_path) not in log_row.outcome

    for bad_hash in ("abc", "", "a" * 63):
        with pytest.raises(ValueError):
            with session_scope(factory) as s:
                verify_file_hash(s, bad_hash)

    captured = capsys.readouterr()
    assert "BEGIN PRIVATE KEY" not in captured.out
    assert "BEGIN PRIVATE KEY" not in captured.err
    engine.dispose()
