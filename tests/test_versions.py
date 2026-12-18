"""Tests for version history service (chains, branching, tampering, rotation)."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import func, select

from origintrace import service
from origintrace.core import chain
from origintrace.core.metadata import UnsupportedImageError
from origintrace.core.records import create_signed_record
from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    public_key_to_pem,
    write_private_key_file,
)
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
from origintrace.versions import (
    RecordNotFoundError,
    VersionError,
    get_chain,
    register_version,
    verify_file_with_history,
    verify_record_chain,
)


def _make_png(
    path: Path,
    size: tuple[int, int] = (20, 20),
    color: tuple[int, int, int] = (10, 20, 30),
) -> Path:
    Image.new("RGB", size, color=color).save(path, format="PNG")
    return path


def _setup(tmp_path: Path):
    db_file = tmp_path / "versions.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)
    key_path = tmp_path / "keys" / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    return db_file, db_url, key_path


def test_register_three_versions_persistence_and_branching(
    tmp_path: Path,
) -> None:
    """Verify V1->V2->V3 chain, persistence across engines, and branching."""
    _db_file, db_url, key_path = _setup(tmp_path)
    img1 = _make_png(tmp_path / "v1.png", (30, 30), (1, 2, 3))
    img2 = _make_png(tmp_path / "v2.png", (24, 24), (4, 5, 6))
    img3 = _make_png(tmp_path / "v3.png", (18, 18), (7, 8, 9))
    img_branch = _make_png(tmp_path / "branch.png", (30, 30), (9, 8, 7))

    engine1 = create_db_engine(db_url)
    factory1 = make_session_factory(engine1)

    with session_scope(factory1) as s:
        uid = repository.create_user(s, "demo@example.com", "pw")
        signer = load_signer(s, key_path)
        r1 = service.register_file(s, signer, uid, img1, "alice", note="orig")
        r2 = register_version(
            s,
            signer,
            uid,
            r1["record_id"],
            img2,
            "bob",
            relationship="edit",
            note="resized",
        )
        r3 = register_version(
            s,
            signer,
            uid,
            r2["record_id"],
            img3,
            "carol",
            relationship="crop",
            note="cropped",
        )
        r_branch = register_version(
            s,
            signer,
            uid,
            r1["record_id"],
            img_branch,
            "dave",
            relationship="resize",
        )

        assert set(r2.keys()) == {
            "record_id",
            "file_sha256",
            "key_id",
            "parent_record_id",
            "relationship",
            "envelope",
        }
        assert r2["envelope"]["record"]["parent_record_id"] == r1["record_id"]
        assert (
            r2["envelope"]["record"]["parent_record_hash"]
            == r1["envelope"]["record_hash"]
        )
        row2 = s.get(ProvenanceRecord, r2["record_id"])
        assert row2 is not None and row2.parent_record_id == r1["record_id"]

        assert len(get_chain(s, r1["record_id"])) == 1
        assert verify_record_chain(s, r1["record_id"]).chain_valid is True

        c3 = get_chain(s, r3["record_id"])
        assert [e["record"]["record_id"] for e in c3] == [
            r1["record_id"],
            r2["record_id"],
            r3["record_id"],
        ]

        cb = verify_record_chain(s, r_branch["record_id"])
        assert cb.chain_valid is True and cb.length == 2

    engine1.dispose()

    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        res3 = verify_record_chain(s, r3["record_id"])
        assert res3.chain_valid is True
        assert res3.length == 3
        assert [lnk["relationship"] for lnk in res3.links] == [
            "original",
            "edit",
            "crop",
        ]
        assert [lnk["registered_by"] for lnk in res3.links] == [
            "alice",
            "bob",
            "carol",
        ]
        json.dumps(res3.to_dict(), allow_nan=False)

    engine2.dispose()


def test_register_version_validation_and_rejections(tmp_path: Path) -> None:
    """Verify parent ownership hiding, duplicates, bad files, keys, and rollback."""
    _db_file, db_url, key_path = _setup(tmp_path)
    img1 = _make_png(tmp_path / "v1.png", (20, 20), (1, 1, 1))
    img2 = _make_png(tmp_path / "v2.png", (22, 22), (2, 2, 2))
    fake_png = tmp_path / "photo.png"
    fake_png.write_text("not an image", encoding="utf-8")

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        u1 = repository.create_user(s, "u1@example.com", "pw")
        u2 = repository.create_user(s, "u2@example.com", "pw")
        signer = load_signer(s, key_path)
        r1 = service.register_file(s, signer, u1, img1, "alice")
        r2 = register_version(
            s, signer, u1, r1["record_id"], img2, "alice", relationship="edit"
        )
        initial_count = s.scalar(select(func.count()).select_from(ProvenanceRecord))

    with pytest.raises(repository.ParentNotFoundError) as exc_other:
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u2,
                r1["record_id"],
                img2,
                "bob",
                relationship="edit",
            )

    with pytest.raises(repository.ParentNotFoundError) as exc_missing:
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                "does-not-exist",
                img2,
                "alice",
                relationship="edit",
            )
    assert str(exc_other.value) == str(exc_missing.value)

    for bad_rel in ("original", "bogus", ""):
        with pytest.raises(ValueError):
            with session_scope(factory) as s:
                register_version(
                    s,
                    signer,
                    u1,
                    r1["record_id"],
                    img2,
                    "alice",
                    relationship=bad_rel,
                )

    with pytest.raises(repository.DuplicateRecordError):
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                r2["record_id"],
                img1,
                "alice",
                relationship="other",
            )

    with pytest.raises(repository.DuplicateRecordError):
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                r2["record_id"],
                img2,
                "alice",
                relationship="other",
            )

    with pytest.raises(UnsupportedImageError):
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                r2["record_id"],
                fake_png,
                "alice",
                relationship="edit",
            )

    with pytest.raises(FileNotFoundError):
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                r2["record_id"],
                tmp_path / "missing.png",
                "alice",
                relationship="edit",
            )

    with pytest.raises(ValueError):
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                r2["record_id"],
                _make_png(tmp_path / "v3.png", (25, 25), (3, 3, 3)),
                "",
                relationship="edit",
            )

    bad_signer = Signer(private_key=generate_private_key(), key_id="0000000000000000")
    with pytest.raises(UnknownKeyError):
        with session_scope(factory) as s:
            register_version(
                s,
                bad_signer,
                u1,
                r2["record_id"],
                tmp_path / "v3.png",
                "alice",
                relationship="edit",
            )

    with session_scope(factory) as s:
        assert (
            s.scalar(select(func.count()).select_from(ProvenanceRecord))
            == initial_count
        )

    with session_scope(factory) as s:
        repository.retire_signing_key(s, signer.key_id)

    with pytest.raises(KeyRetiredError):
        with session_scope(factory) as s:
            register_version(
                s,
                signer,
                u1,
                r2["record_id"],
                tmp_path / "v3.png",
                "alice",
                relationship="edit",
            )

    engine.dispose()


def test_tampering_resign_missing_parent_and_cycle_via_sqlite3(
    tmp_path: Path,
) -> None:
    """Verify sqlite3-simulated tampering, re-signing, missing parent, and cycles."""
    db_file, db_url, key_path = _setup(tmp_path)
    img1 = _make_png(tmp_path / "v1.png", (20, 20), (1, 1, 1))
    img2 = _make_png(tmp_path / "v2.png", (22, 22), (2, 2, 2))
    img3 = _make_png(tmp_path / "v3.png", (24, 24), (3, 3, 3))
    img4 = _make_png(tmp_path / "v4.png", (26, 26), (4, 4, 4))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as s:
        uid = repository.create_user(s, "u@example.com", "pw")
        signer = load_signer(s, key_path)
        r1 = service.register_file(s, signer, uid, img1, "alice")
        r2 = register_version(
            s, signer, uid, r1["record_id"], img2, "bob", relationship="edit"
        )
        r3 = register_version(
            s, signer, uid, r2["record_id"], img3, "carol", relationship="crop"
        )
    engine.dispose()

    # Tamper V1 record_json with raw sqlite3
    with sqlite3.connect(db_file) as conn:
        tampered_rec = dict(r1["envelope"]["record"])
        tampered_rec["registered_by"] = "mallory"
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(tampered_rec), r1["record_id"]),
        )
        conn.commit()

    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        res_tamp = verify_record_chain(s, r3["record_id"])
        assert res_tamp.chain_valid is False
        assert res_tamp.links[0]["record_hash_valid"] is False
        assert res_tamp.links[0]["registered_by"] is None
        assert res_tamp.links[1]["chain_link_valid"] is False

        with pytest.raises(VersionError):
            register_version(
                s,
                signer,
                uid,
                r2["record_id"],
                img4,
                "dave",
                relationship="edit",
            )

        with pytest.raises(RecordNotFoundError):
            get_chain(s, "missing-id")
        with pytest.raises(RecordNotFoundError):
            verify_record_chain(s, "missing-id")
    engine2.dispose()

    # Attacker re-signs V1 with another registered key
    atk_key = generate_private_key()
    atk_env = create_signed_record(img1, atk_key, "attacker")
    with sqlite3.connect(db_file) as conn:
        conn.execute(
            "INSERT INTO signing_keys (key_id, public_key_pem, status, created_at) "
            "VALUES (?, ?, 'active', '2026-12-15T10:00:00Z')",
            (
                key_id_for_public_key(atk_key.public_key()),
                public_key_to_pem(atk_key.public_key()).decode("utf-8"),
            ),
        )
        conn.execute(
            "UPDATE records SET record_json = ?, record_hash = ?, signature = ?, "
            "public_key_id = ? WHERE record_id = ?",
            (
                json.dumps(atk_env["record"]),
                atk_env["record_hash"],
                atk_env["signature"],
                atk_env["public_key_id"],
                r1["record_id"],
            ),
        )
        conn.commit()

    engine3 = create_db_engine(db_url)
    factory3 = make_session_factory(engine3)
    with session_scope(factory3) as s:
        assert verify_record_chain(s, r3["record_id"]).chain_valid is False
    engine3.dispose()

    # Cycle in record_json
    with sqlite3.connect(db_file) as conn:
        cyc_rec = dict(r1["envelope"]["record"])
        cyc_rec["parent_record_id"] = r2["record_id"]
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(cyc_rec), r1["record_id"]),
        )
        conn.commit()

    engine4 = create_db_engine(db_url)
    factory4 = make_session_factory(engine4)
    with session_scope(factory4) as s:
        res_cyc = verify_record_chain(s, r2["record_id"])
        assert res_cyc.chain_valid is False
        assert res_cyc.messages
    engine4.dispose()

    # Missing parent (sqlite3 has FK off by default)
    with sqlite3.connect(db_file) as conn:
        conn.execute("DELETE FROM records WHERE record_id = ?", (r1["record_id"],))
        conn.commit()

    engine5 = create_db_engine(db_url)
    factory5 = make_session_factory(engine5)
    with session_scope(factory5) as s:
        res_miss = verify_record_chain(s, r2["record_id"])
        assert res_miss.chain_valid is False
        assert res_miss.messages
    engine5.dispose()


def test_depth_time_rotation_history_verify_and_gps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify depth limit, timestamp order, rotation, verify_file_with_history, GPS."""
    db_file, db_url, key1_path = _setup(tmp_path)
    key2_path = tmp_path / "keys" / "key2.pem"

    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    img1 = _make_png(tmp_path / "1.png", (10, 10), (1, 1, 1))
    img2 = _make_png(tmp_path / "2.png", (12, 12), (2, 2, 2))
    img3 = _make_png(tmp_path / "3.png", (14, 14), (3, 3, 3))
    img4 = _make_png(tmp_path / "4.png", (16, 16), (4, 4, 4))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        uid = repository.create_user(s, "u@example.com", "pw")
        s1 = load_signer(s, key1_path)
        r1 = service.register_file(s, s1, uid, img1, "alice", now=t0)

        with pytest.raises(VersionError):
            register_version(
                s,
                s1,
                uid,
                r1["record_id"],
                img2,
                "alice",
                relationship="edit",
                now=t0 - timedelta(seconds=5),
            )

        monkeypatch.setattr(chain, "MAX_CHAIN_DEPTH", 3)
        r2 = register_version(
            s,
            s1,
            uid,
            r1["record_id"],
            img2,
            "alice",
            relationship="edit",
            now=t0,
        )
        rotate_signing_key(s, s1.key_id, key2_path)
        s2 = load_signer(s, key2_path)
        r3 = register_version(
            s,
            s2,
            uid,
            r2["record_id"],
            img3,
            "alice",
            relationship="crop",
            now=t0 + timedelta(seconds=5),
        )

        with pytest.raises(VersionError):
            register_version(
                s,
                s2,
                uid,
                r3["record_id"],
                img4,
                "alice",
                relationship="resize",
            )

        res_rot = verify_record_chain(s, r3["record_id"])
        assert res_rot.chain_valid is True
        assert any("retired key" in m.lower() for m in res_rot.messages)

        # verify_file_with_history on V3
        hist_v3 = verify_file_with_history(s, img3)
        assert hist_v3["outcome"] == OUTCOME_EXACT_MATCH
        assert hist_v3["matches"][0]["result"]["chain_valid"] is True
        assert hist_v3["matches"][0]["history"]["length"] == 3
        json.dumps(hist_v3, allow_nan=False)

        # Changed copy -> no_match, history None
        changed = tmp_path / "changed.png"
        changed.write_bytes(img3.read_bytes() + b"\x00")
        hist_chg = verify_file_with_history(s, changed)
        assert hist_chg["outcome"] == OUTCOME_NO_MATCH
        assert hist_chg["matches"] == []

        # GPS safety
        gps_jpg = tmp_path / "gps.jpg"
        exif = Image.Exif()
        exif[0x010F] = "Cam"
        exif[0x8825] = {
            1: "N",
            2: (12.0, 34.0, 56.0),
            3: "E",
            4: (78.0, 9.0, 10.0),
        }
        Image.new("RGB", (20, 20)).save(gps_jpg, format="JPEG", exif=exif)
        r_gps = service.register_file(s, s2, uid, gps_jpg, "alice")
        hist_gps = verify_file_with_history(s, gps_jpg)
        assert not any(
            "retired key" in m.lower()
            for m in hist_gps["matches"][0]["history"]["messages"]
        )
        serialized_gps = json.dumps(hist_gps, allow_nan=False)
        for coord in ("12.0", "34.0", "56.0", "78.0"):
            assert coord not in serialized_gps
        _ = r_gps

        log_count = s.scalar(select(func.count()).select_from(VerificationLog))
        assert log_count == 3

    engine.dispose()

    # Tamper V1 -> V3 file still exact_match, chain_valid False
    with sqlite3.connect(db_file) as conn:
        tamp_v1 = dict(r1["envelope"]["record"])
        tamp_v1["registered_by"] = "mallory"
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(tamp_v1), r1["record_id"]),
        )
        conn.commit()

    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        hist_broken = verify_file_with_history(s, img3)
        assert hist_broken["outcome"] == OUTCOME_EXACT_MATCH
        assert hist_broken["matches"][0]["result"]["chain_valid"] is False
        assert any("version history" in m.lower() for m in hist_broken["messages"])
    engine2.dispose()

    # Tamper V3 itself -> insufficient_provenance and history None
    with sqlite3.connect(db_file) as conn:
        tamp_v3 = dict(r3["envelope"]["record"])
        tamp_v3["registered_by"] = "mallory"
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(tamp_v3), r3["record_id"]),
        )
        conn.commit()

    engine3 = create_db_engine(db_url)
    factory3 = make_session_factory(engine3)
    with session_scope(factory3) as s:
        hist_tamp3 = verify_file_with_history(s, img3)
        assert hist_tamp3["outcome"] == OUTCOME_INSUFFICIENT
        assert hist_tamp3["matches"][0]["history"] is None
    engine3.dispose()

    # Verify core purity: no file in src/origintrace/core imports versions
    core_dir = Path(__file__).resolve().parent.parent / "src" / "origintrace" / "core"
    for py_file in core_dir.glob("*.py"):
        assert "versions" not in py_file.read_text(encoding="utf-8")

    captured = capsys.readouterr()
    assert "BEGIN PRIVATE KEY" not in captured.out
    assert "BEGIN PRIVATE KEY" not in captured.err


def test_register_version_rollback_leaves_records_empty(tmp_path: Path) -> None:
    """Verify exception inside session_scope rolls back register_version."""
    _db_file, db_url, key_path = _setup(tmp_path)
    img1 = _make_png(tmp_path / "1.png", (10, 10), (1, 1, 1))
    img2 = _make_png(tmp_path / "2.png", (12, 12), (2, 2, 2))
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        uid = repository.create_user(s, "u@example.com", "pw")
        s1 = load_signer(s, key_path)
        r1 = service.register_file(s, s1, uid, img1, "alice")

    with pytest.raises(RuntimeError):
        with session_scope(factory) as s:
            register_version(
                s,
                s1,
                uid,
                r1["record_id"],
                img2,
                "alice",
                relationship="edit",
            )
            raise RuntimeError("abort")

    with session_scope(factory) as s:
        assert s.scalar(select(func.count()).select_from(ProvenanceRecord)) == 1

    engine.dispose()
