"""Tests for scripts/make_review_bundle.py."""

import zipfile
from pathlib import Path

from scripts import make_review_bundle


def test_build_bundle_excludes_sensitive_and_generated_files(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "origintrace").mkdir(parents=True)
    (repo / "src" / "origintrace" / "__init__.py").write_text(
        '__version__ = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "README.md").write_text("# OriginTrace\n", encoding="utf-8")

    # Files that must be excluded
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (repo / "keys").mkdir()
    (repo / "keys" / "signing_key.pem").write_text("key\n", encoding="utf-8")
    (repo / "origintrace.db").write_bytes(b"sqlite")
    (repo / ".venv" / "lib").mkdir(parents=True)
    (repo / ".venv" / "lib" / "site.py").write_text("", encoding="utf-8")
    (repo / "frontend" / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "frontend" / "node_modules" / "pkg" / "index.js").write_text(
        "", encoding="utf-8"
    )
    (repo / "__pycache__").mkdir()
    (repo / "__pycache__" / "x.pyc").write_bytes(b"pyc")

    out_zip = tmp_path / "bundle.zip"
    count, size, digest = make_review_bundle.build_bundle(
        repo, out_zip, use_git=False
    )

    assert count == 2
    assert size > 0
    assert len(digest) == 64

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())

    assert "src/origintrace/__init__.py" in names
    assert "README.md" in names
    assert ".env" not in names
    assert "keys/signing_key.pem" not in names
    assert "origintrace.db" not in names
    assert not any(n.startswith(".venv/") for n in names)
    assert not any("node_modules" in n for n in names)
    assert not any("__pycache__" in n for n in names)


def test_main_writes_bundle_and_prints_summary(
    tmp_path: Path, capsys
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Hello\n", encoding="utf-8")
    out_zip = tmp_path / "out.zip"

    rc = make_review_bundle.main(
        ["--root", str(repo), "--out", str(out_zip), "--no-git"]
    )
    assert rc == 0
    assert out_zip.is_file()
    out = capsys.readouterr().out
    assert "1 files" in out
