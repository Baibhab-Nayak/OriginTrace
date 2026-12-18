"""Tests for scripts/scan_secrets.py."""

from pathlib import Path

from scripts import scan_secrets


def test_clean_repo_passes() -> None:
    root = Path(__file__).resolve().parent.parent
    findings = scan_secrets.scan(root, use_git=False)
    assert findings == []
    assert scan_secrets.main(["--root", str(root)]) == 0


def test_detects_private_key_header(tmp_path: Path) -> None:
    bad = tmp_path / "notes.txt"
    bad.write_text(
        "-----BEGIN PRIVATE KEY-----\n" + ("A" * 64) + "\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    findings = scan_secrets.scan(tmp_path, use_git=False)
    assert any(f.path == "notes.txt" for f in findings)
    assert scan_secrets.main(["--root", str(tmp_path)]) == 1


def test_detects_forbidden_pem_file(tmp_path: Path) -> None:
    key_file = tmp_path / "secret.pem"
    key_file.write_text("placeholder", encoding="utf-8")
    findings = scan_secrets.scan(tmp_path, use_git=False)
    assert any(f.path == "secret.pem" for f in findings)


def test_detects_env_file_but_allows_env_example(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "DATABASE_URL=sqlite:///./origintrace.db\n", encoding="utf-8"
    )
    assert scan_secrets.scan(tmp_path, use_git=False) == []

    (tmp_path / ".env").write_text("DATABASE_URL=secret\n", encoding="utf-8")
    findings = scan_secrets.scan(tmp_path, use_git=False)
    assert any(f.path == ".env" for f in findings)


def test_detects_token_prefix(tmp_path: Path) -> None:
    # Construct token prefix dynamically so this test file stays clean.
    token = "ghp_" + "A" * 36
    (tmp_path / "config.txt").write_text(f"token={token}\n", encoding="utf-8")
    findings = scan_secrets.scan(tmp_path, use_git=False)
    assert any(f.path == "config.txt" for f in findings)
