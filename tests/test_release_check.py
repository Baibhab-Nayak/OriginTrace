"""Tests for scripts/release_check.py."""

from pathlib import Path

from scripts import release_check


def test_release_check_passes_with_mocked_subprocesses(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "scan_secrets.py").write_text("", encoding="utf-8")
    (tmp_path / "scripts" / "check.py").write_text("", encoding="utf-8")
    (tmp_path / "README.md").write_text("# OriginTrace\n", encoding="utf-8")

    class _Done:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(release_check.subprocess, "run", lambda *a, **kw: _Done())

    rc = release_check.main(["--skip-frontend"], root=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "PASS     Secret scan" in out
    assert "PASS     Python checks" in out
    assert "SKIPPED  Frontend checks" in out


def test_release_check_warns_on_placeholder_tokens(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "scan_secrets.py").write_text("", encoding="utf-8")
    (tmp_path / "scripts" / "check.py").write_text("", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "https://github.com/YOUR_GITHUB_USERNAME/OriginTrace\n",
        encoding="utf-8",
    )

    class _Done:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(release_check.subprocess, "run", lambda *a, **kw: _Done())

    rc = release_check.main(["--skip-frontend"], root=tmp_path)
    assert rc == 0
    out = capsys.readouterr().out
    assert "WARN     Placeholders" in out
    assert "README.md" in out


def test_release_check_fails_when_step_fails(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "scan_secrets.py").write_text("", encoding="utf-8")
    (tmp_path / "scripts" / "check.py").write_text("", encoding="utf-8")

    class _Fail:
        returncode = 1
        stdout = "boom"
        stderr = ""

    monkeypatch.setattr(release_check.subprocess, "run", lambda *a, **kw: _Fail())

    rc = release_check.main(["--skip-frontend"], root=tmp_path)
    assert rc == 1
    out = capsys.readouterr().out
    assert "FAIL     Secret scan" in out
