"""Tests for scripts/dev_server.py."""

import importlib
from pathlib import Path

import pytest
import uvicorn

from origintrace.db import migrate
from scripts import dev_server


def test_prepare_creates_keys_db_and_respects_existing_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify prepare creates keys/DB, is idempotent, and never prints keys."""
    data_dir = tmp_path / "devdata"
    env: dict[str, str] = {}
    info1 = dev_server.prepare(data_dir, env)

    priv_path = data_dir / "keys" / "signing_key.pem"
    pub_path = data_dir / "keys" / "signing_key.pub.pem"
    assert priv_path.exists()
    assert pub_path.exists()
    assert migrate.current_revision(env["DATABASE_URL"]) == "0002"
    assert info1["key_id"]

    priv_bytes = priv_path.read_bytes()
    info2 = dev_server.prepare(data_dir, env)
    assert priv_path.read_bytes() == priv_bytes
    assert info2["key_id"] == info1["key_id"]

    custom_db = f"sqlite:///{(tmp_path / 'custom.db').as_posix()}"
    env_custom = {
        "DATABASE_URL": custom_db,
        "SIGNING_KEY_PATH": str(priv_path),
        "ORIGINTRACE_ENV": "staging",
    }
    dev_server.prepare(data_dir, env_custom)
    assert env_custom["DATABASE_URL"] == custom_db
    assert env_custom["SIGNING_KEY_PATH"] == str(priv_path)
    assert env_custom["ORIGINTRACE_ENV"] == "staging"

    captured = capsys.readouterr()
    assert "BEGIN PRIVATE KEY" not in captured.out
    assert "BEGIN PRIVATE KEY" not in captured.err


def test_main_check_and_non_loopback_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify --check skips uvicorn.run and non-loopback exits 3."""
    importlib.reload(dev_server)

    def _fail_uvicorn(*_args, **_kwargs) -> None:
        raise AssertionError("uvicorn.run should not be called")

    monkeypatch.setattr(uvicorn, "run", _fail_uvicorn)

    data_dir = tmp_path / "checkdata"
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("ORIGINTRACE_ENV", raising=False)

    code = dev_server.main(["--check", "--data-dir", str(data_dir)])
    assert code == 0
    assert (data_dir / "keys" / "signing_key.pem").exists()
    captured = capsys.readouterr()
    assert "BEGIN PRIVATE KEY" not in captured.out

    assert (
        dev_server.main(
            ["--host", "0.0.0.0", "--check", "--data-dir", str(data_dir)]
        )
        == 3
    )
    assert (
        dev_server.main(
            [
                "--host",
                "0.0.0.0",
                "--allow-remote",
                "--check",
                "--data-dir",
                str(data_dir),
            ]
        )
        == 0
    )
