"""Tests for `origintrace keys list` and `origintrace keys rotate`."""

import json
import os
import stat
from pathlib import Path

from PIL import Image

from origintrace import cli, keymanager, service
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.core.verify import OUTCOME_EXACT_MATCH
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_keys_rotate_and_list_and_errors(tmp_path: Path, monkeypatch, capsys) -> None:
    db_file = tmp_path / "keys_cli.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    old_key = tmp_path / "old.pem"
    write_private_key_file(old_key, generate_private_key())
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SIGNING_KEY_PATH", str(old_key))

    img = tmp_path / "img.png"
    Image.new("RGB", (16, 16), color=(1, 2, 3)).save(img, format="PNG")

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        signer = keymanager.load_signer(session)
        uid = repository.create_user(session, "k@example.com", "hash")
        reg = service.register_file(session, signer, uid, img, "KeyUser")
    engine.dispose()

    old_before = old_key.read_bytes()
    new_key = tmp_path / "new.pem"

    assert cli.main(["keys", "rotate", "--new-key", str(new_key)]) == 0
    out = capsys.readouterr().out
    assert "Set SIGNING_KEY_PATH to the new key file and restart the server." in out
    assert "BEGIN PRIVATE KEY" not in out
    assert old_key.read_bytes() == old_before
    assert new_key.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(new_key.stat().st_mode) == 0o600

    assert cli.main(["keys", "list", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)["keys"]
    assert len(listed) == 2
    assert {item["status"] for item in listed} == {"active", "retired"}

    # Pre-rotation record still verifies as exact_match with retired-key message
    eng2 = create_db_engine(db_url)
    fac2 = make_session_factory(eng2)
    with session_scope(fac2) as session:
        env = repository.get_envelope(session, reg["record_id"])
        assert env is not None
        res, status = keymanager.verify_stored_envelope(
            session, env, reg["file_sha256"]
        )
        assert status == "retired"
        assert res.outcome == OUTCOME_EXACT_MATCH
        assert any("retired key" in m for m in res.messages)
    eng2.dispose()

    # Existing new path -> exit 3
    assert cli.main(["keys", "rotate", "--new-key", str(new_key)]) == 3
    capsys.readouterr()

    # Second rotation of the same retired old key -> exit 3
    assert cli.main(["keys", "rotate", "--new-key", str(tmp_path / "third.pem")]) == 3
    capsys.readouterr()

    # Unknown old key -> exit 3
    unknown = tmp_path / "unknown.pem"
    write_private_key_file(unknown, generate_private_key())
    assert (
        cli.main(
            [
                "keys",
                "rotate",
                "--old-key",
                str(unknown),
                "--new-key",
                str(tmp_path / "fourth.pem"),
            ]
        )
        == 3
    )
    capsys.readouterr()
