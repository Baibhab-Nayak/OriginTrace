"""Tests for the OriginTrace command-line interface."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from PIL import Image

from origintrace import __version__
from origintrace.cli import main
from origintrace.core.hashing import sha256_file


def _make_png(path: Path, color: tuple[int, int, int] = (10, 20, 30)) -> Path:
    Image.new("RGB", (24, 24), color=color).save(path, format="PNG")
    return path


def test_keygen_creates_keys_and_refuses_overwrite(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify keygen creates both keys, prints Key ID, and refuses overwrite."""
    priv_path = tmp_path / "keys" / "test.pem"
    pub_path = tmp_path / "keys" / "test.pub.pem"

    code = main(["keygen", "--key", str(priv_path)])
    captured = capsys.readouterr()

    assert code == 0
    priv_text = priv_path.read_text(encoding="utf-8")
    pub_text = pub_path.read_text(encoding="utf-8")
    assert priv_text.startswith("-----BEGIN PRIVATE KEY-----")
    assert "PRIVATE" not in pub_text
    assert "Key ID" in captured.out
    assert priv_text not in captured.out

    priv_bytes = priv_path.read_bytes()
    pub_bytes = pub_path.read_bytes()
    code_again = main(["keygen", "--key", str(priv_path)])
    assert code_again == 3
    assert priv_path.read_bytes() == priv_bytes
    assert pub_path.read_bytes() == pub_bytes


def test_keygen_with_password_and_mismatch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify keygen --password encrypts key and rejects mismatching input."""
    priv_path = tmp_path / "enc.pem"
    pub_path = tmp_path / "enc.pub.pem"

    answers = iter(["secret-pass", "secret-pass"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(answers))
    assert main(["keygen", "--key", str(priv_path), "--password"]) == 0
    capsys.readouterr()
    assert priv_path.read_text(encoding="utf-8").startswith(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----"
    )

    priv_bad = tmp_path / "bad.pem"
    pub_bad = tmp_path / "bad.pub.pem"
    bad_answers = iter(["one", "two"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(bad_answers))
    assert main(["keygen", "--key", str(priv_bad), "--password"]) == 3
    assert not priv_bad.exists()
    assert not pub_bad.exists()


def test_register_creates_record_and_respects_force(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify register writes default record file and refuses overwrite."""
    key_path = tmp_path / "signing.pem"
    assert main(["keygen", "--key", str(key_path)]) == 0
    capsys.readouterr()

    img = _make_png(tmp_path / "photo.png")
    expected_out = Path(f"{img}.origintrace.json")

    code = main(["register", str(img), "--by", "alice", "--key", str(key_path)])
    out = capsys.readouterr().out

    assert code == 0
    assert expected_out.exists()
    envelope = json.loads(expected_out.read_text(encoding="utf-8"))
    assert set(envelope.keys()) == {
        "record",
        "record_hash",
        "signature",
        "public_key_id",
    }
    assert sha256_file(img) in out

    assert (
        main(["register", str(img), "--by", "alice", "--key", str(key_path)])
        == 3
    )
    capsys.readouterr()

    assert (
        main(
            [
                "register",
                str(img),
                "--by",
                "alice",
                "--key",
                str(key_path),
                "--force",
            ]
        )
        == 0
    )


def test_register_error_cases_no_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify invalid --by, missing image, and fake PNG exit 3 without tracebacks."""
    key_path = tmp_path / "signing.pem"
    assert main(["keygen", "--key", str(key_path)]) == 0
    capsys.readouterr()

    img = _make_png(tmp_path / "valid.png")
    assert main(["register", str(img), "--by", "", "--key", str(key_path)]) == 3
    err1 = capsys.readouterr().err
    assert "Traceback" not in err1

    assert (
        main(
            [
                "register",
                str(tmp_path / "missing.png"),
                "--by",
                "alice",
                "--key",
                str(key_path),
            ]
        )
        == 3
    )
    err2 = capsys.readouterr().err
    assert "Traceback" not in err2

    fake_png = tmp_path / "photo.png"
    fake_png.write_text("not an image", encoding="utf-8")
    assert (
        main(["register", str(fake_png), "--by", "alice", "--key", str(key_path)])
        == 3
    )
    err3 = capsys.readouterr().err
    assert "Traceback" not in err3


def test_register_with_encrypted_key_and_env_var(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify SIGNING_KEY_PATH env var and encrypted key password prompt."""
    key_path = tmp_path / "env_key.pem"
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    pw_gen = iter(["pass123", "pass123"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": next(pw_gen))
    assert main(["keygen", "--password"]) == 0
    capsys.readouterr()

    img = _make_png(tmp_path / "env.png")
    monkeypatch.setattr("getpass.getpass", lambda _prompt="": "pass123")
    assert main(["register", str(img), "--by", "alice", "--password"]) == 0
    capsys.readouterr()

    monkeypatch.setattr("getpass.getpass", lambda _prompt="": "wrong-pass")
    assert (
        main(["register", str(img), "--by", "alice", "--password", "--force"])
        == 3
    )


def test_verify_outcomes_and_json_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify exact_match, no_match, tampered, wrong key, and --json output."""
    key_path = tmp_path / "k1.pem"
    pub_path = tmp_path / "k1.pub.pem"
    other_key_path = tmp_path / "k2.pem"
    other_pub_path = tmp_path / "k2.pub.pem"
    assert main(["keygen", "--key", str(key_path)]) == 0
    assert main(["keygen", "--key", str(other_key_path)]) == 0
    capsys.readouterr()

    img = _make_png(tmp_path / "img.png")
    rec_path = Path(f"{img}.origintrace.json")
    assert main(["register", str(img), "--by", "alice", "--key", str(key_path)]) == 0
    capsys.readouterr()

    code_ok = main(["verify", str(img), str(rec_path), "--public-key", str(pub_path)])
    out_ok = capsys.readouterr().out
    assert code_ok == 0
    assert "EXACT MATCH" in out_ok
    assert "not confirm" in out_ok.lower()

    copied = tmp_path / "copy.png"
    copied.write_bytes(img.read_bytes() + b"\x00")
    code_mod = main(
        ["verify", str(copied), str(rec_path), "--public-key", str(pub_path)]
    )
    out_mod = capsys.readouterr().out
    assert code_mod == 1
    assert "NO MATCH" in out_mod

    tampered_path = tmp_path / "tampered.json"
    tampered_data = json.loads(rec_path.read_text(encoding="utf-8"))
    tampered_data["record"]["registered_by"] = "mallory"
    tampered_path.write_text(json.dumps(tampered_data), encoding="utf-8")
    code_tamp = main(
        ["verify", str(img), str(tampered_path), "--public-key", str(pub_path)]
    )
    out_tamp = capsys.readouterr().out
    assert code_tamp == 2
    assert "INSUFFICIENT PROVENANCE" in out_tamp

    code_wrong = main(
        ["verify", str(img), str(rec_path), "--public-key", str(other_pub_path)]
    )
    capsys.readouterr()
    assert code_wrong == 2

    code_json = main(
        ["verify", str(img), str(rec_path), "--public-key", str(pub_path), "--json"]
    )
    json_out = capsys.readouterr().out
    assert code_json == 0
    parsed = json.loads(json_out)
    assert set(parsed.keys()) == {
        "outcome",
        "file_hash_matches",
        "signature_valid",
        "record_hash_valid",
        "chain_valid",
        "record_id",
        "messages",
    }


def test_verify_bad_record_files_exit_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify missing, invalid JSON, non-object, and >1 MiB records exit 3."""
    key_path = tmp_path / "k.pem"
    pub_path = tmp_path / "k.pub.pem"
    assert main(["keygen", "--key", str(key_path)]) == 0
    capsys.readouterr()
    img = _make_png(tmp_path / "img.png")

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")

    list_json = tmp_path / "list.json"
    list_json.write_text("[1, 2, 3]", encoding="utf-8")

    huge_json = tmp_path / "huge.json"
    huge_json.write_bytes(b" " * (1024 * 1024 + 1))

    for rec in (tmp_path / "missing.json", bad_json, list_json, huge_json):
        code = main(["verify", str(img), str(rec), "--public-key", str(pub_path)])
        err = capsys.readouterr().err
        assert code == 3
        assert "Traceback" not in err


def test_python_m_origintrace_version_and_no_subcommand() -> None:
    """Verify `python -m origintrace --version` and empty args handling."""
    proc = subprocess.run(
        [sys.executable, "-m", "origintrace", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert __version__ in proc.stdout

    with pytest.raises(SystemExit) as exc_info:
        main([])
    assert exc_info.value.code != 0
