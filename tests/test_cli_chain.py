"""Tests for CLI version chain support (register --parent and chain)."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PIL import Image

from origintrace import cli
from origintrace.core.records import create_signed_record
from origintrace.core.signing import load_private_key_pem


def _make_png(path: Path, color: tuple[int, int, int]) -> Path:
    Image.new("RGB", (16, 16), color=color).save(path, format="PNG")
    return path


def _keygen(tmp_path: Path, name: str = "signing_key.pem") -> tuple[Path, Path]:
    priv = tmp_path / name
    pub = priv.with_suffix(".pub.pem")
    assert cli.main(["keygen", "--key", str(priv)]) == 0
    return priv, pub


def test_register_with_parent_and_relationship(tmp_path: Path, capsys) -> None:
    priv, _ = _keygen(tmp_path)
    orig_img = _make_png(tmp_path / "orig.png", (10, 20, 30))
    edit_img = _make_png(tmp_path / "edit.png", (40, 50, 60))

    assert (
        cli.main(["register", str(orig_img), "--by", "Alice", "--key", str(priv)]) == 0
    )
    capsys.readouterr()

    orig_rec_path = tmp_path / "orig.png.origintrace.json"
    orig_before = orig_rec_path.read_bytes()
    orig_env = json.loads(orig_before.decode("utf-8"))

    rc = cli.main(
        [
            "register",
            str(edit_img),
            "--by",
            "Alice",
            "--key",
            str(priv),
            "--parent",
            str(orig_rec_path),
            "--relationship",
            "edit",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert f"Parent record: {orig_env['record']['record_id']}" in out
    assert "Relationship: edit" in out
    assert orig_rec_path.read_bytes() == orig_before

    edit_env = json.loads(
        (tmp_path / "edit.png.origintrace.json").read_text(encoding="utf-8")
    )
    assert edit_env["record"]["parent_record_id"] == orig_env["record"]["record_id"]
    assert edit_env["record"]["parent_record_hash"] == orig_env["record_hash"]


def test_register_parent_validation_errors(tmp_path: Path, capsys) -> None:
    priv, _ = _keygen(tmp_path)
    orig_img = _make_png(tmp_path / "orig.png", (10, 20, 30))
    edit_img = _make_png(tmp_path / "edit.png", (40, 50, 60))
    assert (
        cli.main(["register", str(orig_img), "--by", "Alice", "--key", str(priv)]) == 0
    )
    orig_rec = tmp_path / "orig.png.origintrace.json"
    out_rec = tmp_path / "edit.png.origintrace.json"
    capsys.readouterr()

    assert (
        cli.main(
            [
                "register",
                str(edit_img),
                "--by",
                "Alice",
                "--key",
                str(priv),
                "--parent",
                str(orig_rec),
            ]
        )
        == 3
    )
    assert not out_rec.exists()

    assert (
        cli.main(
            [
                "register",
                str(edit_img),
                "--by",
                "Alice",
                "--key",
                str(priv),
                "--relationship",
                "edit",
            ]
        )
        == 3
    )
    assert not out_rec.exists()

    with pytest.raises(SystemExit):
        cli.main(
            [
                "register",
                str(edit_img),
                "--by",
                "Alice",
                "--key",
                str(priv),
                "--parent",
                str(orig_rec),
                "--relationship",
                "original",
            ]
        )
    assert not out_rec.exists()

    for bad_name, content in (
        ("bad.json", b"{not-json"),
        ("list.json", b"[]"),
        ("big.json", b" " * (1024 * 1024 + 10)),
    ):
        bad_path = tmp_path / bad_name
        bad_path.write_bytes(content)
        assert (
            cli.main(
                [
                    "register",
                    str(edit_img),
                    "--by",
                    "Alice",
                    "--key",
                    str(priv),
                    "--parent",
                    str(bad_path),
                    "--relationship",
                    "edit",
                ]
            )
            == 3
        )
        assert not out_rec.exists()

    assert (
        cli.main(
            [
                "register",
                str(edit_img),
                "--by",
                "Alice",
                "--key",
                str(priv),
                "--parent",
                str(tmp_path / "missing.json"),
                "--relationship",
                "edit",
            ]
        )
        == 3
    )
    assert not out_rec.exists()

    future_key = load_private_key_pem(priv.read_bytes())
    future_env = create_signed_record(
        orig_img,
        future_key,
        "Alice",
        now=datetime.now(timezone.utc) + timedelta(days=1),
    )
    future_rec = tmp_path / "future.json"
    future_rec.write_text(json.dumps(future_env), encoding="utf-8")
    assert (
        cli.main(
            [
                "register",
                str(edit_img),
                "--by",
                "Alice",
                "--key",
                str(priv),
                "--parent",
                str(future_rec),
                "--relationship",
                "edit",
            ]
        )
        == 3
    )
    assert not out_rec.exists()


def test_register_without_parent_unchanged_output(tmp_path: Path, capsys) -> None:
    priv, _ = _keygen(tmp_path)
    img = _make_png(tmp_path / "plain.png", (1, 2, 3))
    capsys.readouterr()

    assert cli.main(["register", str(img), "--by", "Bob", "--key", str(priv)]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 6
    assert lines[-1].startswith("This records the file's fingerprint")


def test_chain_cli_valid_tampered_and_errors(tmp_path: Path, capsys) -> None:
    priv1, pub1 = _keygen(tmp_path, "k1.pem")
    priv2, pub2 = _keygen(tmp_path, "k2.pem")
    _, wrong_pub = _keygen(tmp_path, "wrong.pem")

    img1 = _make_png(tmp_path / "v1.png", (10, 10, 10))
    img2 = _make_png(tmp_path / "v2.png", (20, 20, 20))
    img3 = _make_png(tmp_path / "v3.png", (30, 30, 30))

    r1 = tmp_path / "v1.png.origintrace.json"
    r2 = tmp_path / "v2.png.origintrace.json"
    r3 = tmp_path / "v3.png.origintrace.json"

    assert cli.main(["register", str(img1), "--by", "A", "--key", str(priv1)]) == 0
    assert (
        cli.main(
            [
                "register",
                str(img2),
                "--by",
                "A",
                "--key",
                str(priv2),
                "--parent",
                str(r1),
                "--relationship",
                "edit",
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "register",
                str(img3),
                "--by",
                "A",
                "--key",
                str(priv1),
                "--parent",
                str(r2),
                "--relationship",
                "crop",
            ]
        )
        == 0
    )
    capsys.readouterr()

    rc = cli.main(
        [
            "chain",
            str(r1),
            str(r2),
            str(r3),
            "--public-key",
            str(pub1),
            "--public-key",
            str(pub2),
            "--image",
            str(img3),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "VALID CHAIN" in out
    assert "Versions: 3" in out
    assert "Image matches newest record: yes" in out
    assert "does not detect edits that were never registered" in out

    # Original image instead of newest -> exit 1
    assert (
        cli.main(
            [
                "chain",
                str(r1),
                str(r2),
                str(r3),
                "--public-key",
                str(pub1),
                "--public-key",
                str(pub2),
                "--image",
                str(img1),
            ]
        )
        == 1
    )
    capsys.readouterr()

    # --json format
    assert (
        cli.main(
            [
                "chain",
                str(r1),
                str(r2),
                str(r3),
                "--public-key",
                str(pub1),
                "--public-key",
                str(pub2),
                "--json",
            ]
        )
        == 0
    )
    parsed = json.loads(capsys.readouterr().out)
    assert set(parsed.keys()) == {
        "chain_valid",
        "length",
        "root_record_id",
        "head_record_id",
        "links",
        "messages",
        "image_matches",
    }
    assert parsed["image_matches"] is None

    # Only one key supplied -> fails
    assert (
        cli.main(["chain", str(r1), str(r2), str(r3), "--public-key", str(pub1)]) == 2
    )
    capsys.readouterr()

    # Wrong key -> fails
    assert (
        cli.main(["chain", str(r1), str(r2), str(r3), "--public-key", str(wrong_pub)])
        == 2
    )
    capsys.readouterr()

    # Middle record removed -> fails
    assert cli.main(["chain", str(r1), str(r3), "--public-key", str(pub1)]) == 2
    capsys.readouterr()

    # Reversed order -> fails
    assert (
        cli.main(
            [
                "chain",
                str(r3),
                str(r2),
                str(r1),
                "--public-key",
                str(pub1),
                "--public-key",
                str(pub2),
            ]
        )
        == 2
    )
    capsys.readouterr()

    # Tampered parent (registered_by changed) -> fails and hides untrusted label
    tampered = json.loads(r1.read_text(encoding="utf-8"))
    tampered["record"]["registered_by"] = "Mallory"
    r1_tampered = tmp_path / "r1_tampered.json"
    r1_tampered.write_text(json.dumps(tampered), encoding="utf-8")
    assert (
        cli.main(
            [
                "chain",
                str(r1_tampered),
                str(r2),
                "--public-key",
                str(pub1),
                "--public-key",
                str(pub2),
            ]
        )
        == 2
    )
    t_out = capsys.readouterr().out
    assert "INVALID CHAIN" in t_out
    assert "1. Unverified record" in t_out

    # Attacker re-sign -> fails
    attacker_key = load_private_key_pem((tmp_path / "wrong.pem").read_bytes())
    forged_r1 = create_signed_record(img1, attacker_key, "Attacker")
    r1_forged = tmp_path / "r1_forged.json"
    r1_forged.write_text(json.dumps(forged_r1), encoding="utf-8")
    assert (
        cli.main(
            [
                "chain",
                str(r1_forged),
                str(r2),
                "--public-key",
                str(pub1),
                "--public-key",
                str(pub2),
                "--public-key",
                str(wrong_pub),
            ]
        )
        == 2
    )
    capsys.readouterr()

    # Bad files -> exit 3, no traceback
    bad_json = tmp_path / "bad_chain.json"
    bad_json.write_text("{", encoding="utf-8")
    list_json = tmp_path / "list_chain.json"
    list_json.write_text("[]", encoding="utf-8")
    big_json = tmp_path / "big_chain.json"
    big_json.write_bytes(b" " * (1024 * 1024 + 5))
    for bad in (tmp_path / "nope.json", bad_json, list_json, big_json):
        assert cli.main(["chain", str(bad), "--public-key", str(pub1)]) == 3
        err = capsys.readouterr().err
        assert "Traceback" not in err
