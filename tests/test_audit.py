"""Tests for src/origintrace/audit.py."""

import json
import sqlite3
from pathlib import Path

from PIL import Image

from origintrace import audit, keymanager, service, versions
from origintrace.core.hashing import sha256_file
from origintrace.core.signing import (
    generate_private_key,
    public_key_to_pem,
    write_private_key_file,
)
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def _make_png(path: Path, color: tuple[int, int, int]) -> Path:
    Image.new("RGB", (16, 16), color=color).save(path, format="PNG")
    return path


def _setup_populated_db(tmp_path: Path, monkeypatch) -> tuple[Path, str, list[str]]:
    db_file = tmp_path / "audit.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    img1 = _make_png(tmp_path / "1.png", (10, 0, 0))
    img2 = _make_png(tmp_path / "2.png", (0, 20, 0))
    img3 = _make_png(tmp_path / "3.png", (0, 0, 30))

    with session_scope(factory) as session:
        signer = keymanager.load_signer(session)
        uid = repository.create_user(session, "alice@example.com", "hash")
        r1 = service.register_file(
            session, signer, uid, img1, "SECRET_REGISTRANT_MARKER"
        )
        r2 = versions.register_version(
            session,
            signer,
            uid,
            r1["record_id"],
            img2,
            "SECRET_REGISTRANT_MARKER",
            relationship="edit",
        )
        r3 = versions.register_version(
            session,
            signer,
            uid,
            r1["record_id"],
            img3,
            "SECRET_REGISTRANT_MARKER",
            relationship="crop",
        )
    engine.dispose()
    return db_file, db_url, [r1["record_id"], r2["record_id"], r3["record_id"]]


def test_audit_empty_and_clean_db_and_read_only(tmp_path: Path, monkeypatch) -> None:
    empty_db = tmp_path / "empty.db"
    empty_url = f"sqlite:///{empty_db.as_posix()}"
    migrate.upgrade_to_head(empty_url)
    eng0 = create_db_engine(empty_url)
    fac0 = make_session_factory(eng0)
    with session_scope(fac0) as session:
        rep0 = audit.audit_database(session)
    eng0.dispose()
    assert rep0.ok is True
    assert rep0.records_checked == 0
    assert rep0.keys_checked == 0
    assert rep0.chains_checked == 0

    db_file, db_url, rids = _setup_populated_db(tmp_path, monkeypatch)

    # Checkpoint WAL before hashing so file bytes are stable.
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    before_hash = sha256_file(db_file)

    eng = create_db_engine(db_url)
    fac = make_session_factory(eng)
    with session_scope(fac) as session:
        rep = audit.audit_database(session)
        limited = audit.audit_database(session, max_records=2)
    eng.dispose()

    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    assert sha256_file(db_file) == before_hash

    assert rep.ok is True
    assert rep.records_checked == 3
    assert rep.keys_checked == 1
    assert rep.chains_checked == 2
    assert limited.records_checked == 2

    # Retired key does not by itself produce a finding.
    eng2 = create_db_engine(db_url)
    fac2 = make_session_factory(eng2)
    with session_scope(fac2) as session:
        kid = session.execute(
            __import__("sqlalchemy").text("SELECT key_id FROM signing_keys LIMIT 1")
        ).scalar_one()
        repository.retire_signing_key(session, kid)
    with session_scope(fac2) as session:
        rep_ret = audit.audit_database(session)
    eng2.dispose()
    assert rep_ret.ok is True


def test_audit_detects_each_tamper_and_never_leaks_record_text(
    tmp_path: Path, monkeypatch
) -> None:
    def _run_tamper(sql_fn) -> dict:
        sub = tmp_path / f"case_{sql_fn.__name__}"
        sub.mkdir()
        db_file, db_url, rids = _setup_populated_db(sub, monkeypatch)
        conn = sqlite3.connect(str(db_file))
        sql_fn(conn, rids)
        conn.commit()
        conn.close()
        eng = create_db_engine(db_url)
        fac = make_session_factory(eng)
        with session_scope(fac) as session:
            rep = audit.audit_database(session).to_dict()
        eng.dispose()
        assert "SECRET_REGISTRANT_MARKER" not in json.dumps(rep)
        return rep

    def _bad_json(conn, rids):
        conn.execute(
            "UPDATE records SET record_json = '{bad' WHERE record_id = ?", (rids[1],)
        )

    def _edited_json(conn, rids):
        raw = conn.execute(
            "SELECT record_json FROM records WHERE record_id = ?", (rids[1],)
        ).fetchone()[0]
        rec = json.loads(raw)
        rec["registered_by"] = "Mallory"
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(rec), rids[1]),
        )

    def _bad_hash_col(conn, rids):
        conn.execute(
            "UPDATE records SET record_hash = ? WHERE record_id = ?",
            ("0" * 64, rids[1]),
        )

    def _bad_sha_col(conn, rids):
        conn.execute(
            "UPDATE records SET file_sha256 = ? WHERE record_id = ?",
            ("f" * 64, rids[1]),
        )

    def _bad_sig(conn, rids):
        conn.execute(
            "UPDATE records SET signature = 'AAAA' WHERE record_id = ?", (rids[1],)
        )

    def _unknown_key(conn, rids):
        conn.execute(
            "UPDATE records SET public_key_id = '0123456789abcdef' WHERE record_id = ?",
            (rids[1],),
        )

    def _bad_key_pem(conn, _rids):
        other = public_key_to_pem(generate_private_key().public_key()).decode("utf-8")
        conn.execute("UPDATE signing_keys SET public_key_pem = ?", (other,))

    def _missing_parent(conn, rids):
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("DELETE FROM records WHERE record_id = ?", (rids[0],))

    assert "record_json_unreadable" in {
        f["code"] for f in _run_tamper(_bad_json)["findings"]
    }
    codes_edit = {f["code"] for f in _run_tamper(_edited_json)["findings"]}
    assert "record_hash_mismatch" in codes_edit
    assert "signature_invalid" in codes_edit
    assert "record_hash_mismatch" in {
        f["code"] for f in _run_tamper(_bad_hash_col)["findings"]
    }
    assert "column_mismatch" in {
        f["code"] for f in _run_tamper(_bad_sha_col)["findings"]
    }
    assert "signature_invalid" in {f["code"] for f in _run_tamper(_bad_sig)["findings"]}
    assert "key_unknown" in {f["code"] for f in _run_tamper(_unknown_key)["findings"]}
    assert "key_integrity" in {f["code"] for f in _run_tamper(_bad_key_pem)["findings"]}
    assert "parent_missing" in {
        f["code"] for f in _run_tamper(_missing_parent)["findings"]
    }
