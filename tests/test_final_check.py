"""Tests for scripts/final_check.py."""

from pathlib import Path

from scripts import final_check


def test_final_check_order_flags_and_failure_continuation(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    calls: list[tuple[list[str], bool]] = []

    def _fake_run(
        cmd, cwd=None, capture_output=False, text=False, check=False, shell=False
    ):
        calls.append((list(cmd), bool(shell)))

        class _Res:
            returncode = 1 if "coverage_gate.py" in cmd[1] else 0
            stdout = "cov failed" if returncode else ""
            stderr = ""

        return _Res()

    monkeypatch.setattr(final_check.subprocess, "run", _fake_run)

    rc = final_check.main(["--skip-frontend", "--audit", "--mutation"], root=tmp_path)
    assert rc == 1
    assert len(calls) == 6
    assert all(shell is False for _, shell in calls)
    assert "security_lint.py" in calls[0][0][1]
    assert "release_check.py" in calls[1][0][1]
    assert "--skip-frontend" in calls[1][0]
    assert "--audit" in calls[1][0]
    assert "coverage_gate.py" in calls[2][0][1]
    assert "demo_all.py" in calls[3][0][1]
    assert "mutation_smoke.py" in calls[4][0][1]
    assert "make_review_bundle.py" in calls[5][0][1]

    out = capsys.readouterr().out
    assert "FAIL     Coverage gate" in out
    assert "PASS     Review bundle" in out


def test_final_check_skips_mutation_by_default(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    calls: list[list[str]] = []

    def _fake_run(cmd, cwd=None, capture_output=False, text=False, check=False):
        calls.append(list(cmd))

        class _Res:
            returncode = 0
            stdout = ""
            stderr = ""

        return _Res()

    monkeypatch.setattr(final_check.subprocess, "run", _fake_run)
    assert final_check.main([], root=tmp_path) == 0
    assert len(calls) == 5
    assert "SKIPPED  Mutation smoke test" in capsys.readouterr().out
