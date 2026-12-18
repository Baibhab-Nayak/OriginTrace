"""Tests for python -m origintrace.serve CLI and preflight checks."""

import importlib
import os
from pathlib import Path

import pytest
import uvicorn

from origintrace import serve
from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    write_private_key_file,
)
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_serve_prepare_and_auto_keygen(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify missing key error, AUTO_KEYGEN behavior, and sentinel preservation."""
    importlib.reload(serve)
    db_url = f"sqlite:///{(tmp_path / 'serve.db').as_posix()}"
    key_path = tmp_path / "keys" / "signing_key.pem"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))
    monkeypatch.delenv("ORIGINTRACE_AUTO_KEYGEN", raising=False)

    assert serve.main(["--check"]) == 3
    err = capsys.readouterr().err
    assert "keygen" in err
    assert db_url not in err
    assert "BEGIN PRIVATE KEY" not in err

    monkeypatch.setenv("ORIGINTRACE_AUTO_KEYGEN", "true")
    assert serve.main(["--check"]) == 0
    out = capsys.readouterr().out
    assert "Ready" in out
    assert key_path.exists()
    assert key_path.with_suffix(".pub.pem").exists()
    assert "BEGIN PRIVATE KEY" not in out

    # Sentinel key is never overwritten even with AUTO_KEYGEN=true
    sentinel_bytes = key_path.read_bytes()
    assert serve.main(["--check"]) == 0
    assert key_path.read_bytes() == sentinel_bytes


def test_serve_retired_key_posix_perms_and_host_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify retired key rejection, POSIX permissions, and uvicorn args."""
    db_url = f"sqlite:///{(tmp_path / 'serve2.db').as_posix()}"
    key_path = tmp_path / "keys" / "k.pem"
    priv = generate_private_key()
    write_private_key_file(key_path, priv)
    kid = key_id_for_public_key(priv.public_key())

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))
    monkeypatch.delenv("ORIGINTRACE_AUTO_KEYGEN", raising=False)
    monkeypatch.delenv("ORIGINTRACE_ALLOW_REMOTE", raising=False)

    called: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def _fake_uvicorn(*args: object, **kwargs: object) -> None:
        called.append((args, dict(kwargs)))

    monkeypatch.setattr(uvicorn, "run", _fake_uvicorn)

    assert serve.main(["--host", "0.0.0.0", "--check"]) == 3
    assert called == []

    assert serve.main(["--check"]) == 0
    assert called == []

    monkeypatch.setenv("ORIGINTRACE_ALLOW_REMOTE", "true")
    assert serve.main(["--host", "0.0.0.0", "--port", "9000"]) == 0
    assert len(called) == 1
    assert called[0][0][0] == "origintrace.api.serve:create_production_app"
    assert called[0][1]["factory"] is True

    # Retired key -> exit 3
    migrate.upgrade_to_head(db_url)
    eng = create_db_engine(db_url)
    with session_scope(make_session_factory(eng)) as s:
        repository.retire_signing_key(s, kid)
    eng.dispose()
    assert serve.main(["--check"]) == 3

    if os.name != "nt":
        os.chmod(key_path, 0o644)
        assert serve.main(["--check"]) == 3
