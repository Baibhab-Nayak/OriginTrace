"""Tests for src/origintrace/ops_cli.py (audit, backup, restore-check)."""

import json
import os
import sqlite3
import stat
from pathlib import Path

from PIL import Image

from origintrace import cli, keymanager, service
from origintrace.core.hashing import sha256_file
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def _setup_db(tmp_path: Path, monkeypatch) -> tuple[Path, str, Path]:
    db_file = tmp_path / "ops.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    img = tmp_path / "sample.png"
    Image.new("RGB", (16, 16), color=(1, 2, 3)).save(img, format="PNG")
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        signer = keymanager.load_signer(session)
        uid = repository.create_user(session, "ops@example.com", "hash")
        service.register_file(session, signer, uid, img, "OpsUser")
    engine.dispose()
    return db_file, db_url, key_path


def test_ops_audit_clean_json_and_tampered(tmp_path: Path, monkeypatch, capsys) -> None:
    db_file, db_url, _ = _setup_db(tmp_path, monkeypatch)

    assert cli.main(["audit"]) == 0
    out = capsys.readouterr().out
    assert "Findings: 0" in out
    assert db_url not in out

    assert cli.main(["audit", "--json"]) == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is True

    conn = sqlite3.connect(str(db_file))
    conn.execute("UPDATE records SET signature = 'AAAA'")
    conn.commit()
    conn.close()

    assert cli.main(["audit"]) == 2
    t_out = capsys.readouterr().out
    assert "signature_invalid" in t_out


def test_ops_backup_and_restore_check(tmp_path: Path, monkeypatch, capsys) -> None:
    db_file, _db_url, key_path = _setup_db(tmp_path, monkeypatch)
    bdir = tmp_path / "backup1"

    assert cli.main(["backup", "--out", str(bdir)]) == 0
    out = capsys.readouterr().out
    assert "Records: 1" in out
    assert not (bdir / "key").exists()

    manifest = json.loads((bdir / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["record_count"] == 1
    assert manifest["user_count"] == 1
    assert manifest["includes_key"] is False
    assert manifest["sha256"] == sha256_file(bdir / "origintrace.db")

    # Existing folder fails with 3
    assert cli.main(["backup", "--out", str(bdir)]) == 3
    capsys.readouterr()

    # Non-SQLite URL fails with 3
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@localhost/db")
    assert cli.main(["backup", "--out", str(tmp_path / "pg_b")]) == 3
    capsys.readouterr()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file.as_posix()}")

    # Backup with --include-key
    bdir_key = tmp_path / "backup_key"
    assert cli.main(["backup", "--out", str(bdir_key), "--include-key"]) == 0
    k_out = capsys.readouterr().out
    assert "WARNING: this backup contains your private signing key." in k_out
    assert "BEGIN PRIVATE KEY" not in k_out
    copied_key = bdir_key / "key" / key_path.name
    assert copied_key.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(copied_key.stat().st_mode) == 0o600

    # Backup while another connection holds an open write transaction
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    conn.execute("BEGIN IMMEDIATE")
    bdir_tx = tmp_path / "backup_tx"
    try:
        assert cli.main(["backup", "--out", str(bdir_tx)]) == 0
    finally:
        conn.rollback()
        conn.close()
    capsys.readouterr()

    # restore-check passes and does not modify backup files
    before_db_sha = sha256_file(bdir / "origintrace.db")
    before_man_sha = sha256_file(bdir / "MANIFEST.json")
    assert cli.main(["restore-check", str(bdir)]) == 0
    r_out = capsys.readouterr().out
    assert "Restore check: PASSED" in r_out
    assert sha256_file(bdir / "origintrace.db") == before_db_sha
    assert sha256_file(bdir / "MANIFEST.json") == before_man_sha

    # Flip one byte in backup db -> exit 2
    b_bad = tmp_path / "backup_bad_byte"
    assert cli.main(["backup", "--out", str(b_bad)]) == 0
    capsys.readouterr()
    raw_db = bytearray((b_bad / "origintrace.db").read_bytes())
    raw_db[-1] ^= 0xFF
    (b_bad / "origintrace.db").write_bytes(bytes(raw_db))
    assert cli.main(["restore-check", str(b_bad)]) == 2
    capsys.readouterr()

    # Edit manifest hash -> exit 2
    b_man = tmp_path / "backup_bad_man"
    assert cli.main(["backup", "--out", str(b_man)]) == 0
    capsys.readouterr()
    m = json.loads((b_man / "MANIFEST.json").read_text(encoding="utf-8"))
    m["sha256"] = "0" * 64
    (b_man / "MANIFEST.json").write_text(json.dumps(m), encoding="utf-8")
    assert cli.main(["restore-check", str(b_man)]) == 2
    capsys.readouterr()

    # Escaping database_file -> exit 3
    m["database_file"] = "../outside.db"
    (b_man / "MANIFEST.json").write_text(json.dumps(m), encoding="utf-8")
    assert cli.main(["restore-check", str(b_man)]) == 3
    capsys.readouterr()

    # Missing dir -> exit 3
    assert cli.main(["restore-check", str(tmp_path / "nope")]) == 3
    capsys.readouterr()
