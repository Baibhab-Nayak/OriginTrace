"""Tests for scripts/coverage_gate.py."""

import json
from pathlib import Path

import pytest

from scripts import coverage_gate

CRITICAL = (
    "origintrace/core/hashing.py",
    "origintrace/core/canonical.py",
    "origintrace/core/signing.py",
    "origintrace/core/records.py",
    "origintrace/core/verify.py",
    "origintrace/core/chain.py",
)


def _sample_data(overrides: dict[str, tuple[float, int]] | None = None) -> dict:
    overrides = overrides or {}
    files = {}
    for p in CRITICAL:
        pct, stmts = overrides.get(p, (96.0, 100))
        files[f"src/{p}"] = {
            "summary": {
                "percent_covered": pct,
                "num_statements": stmts,
                "covered_lines": pct,
            }
        }
    files["src/origintrace/core/metadata.py"] = {
        "summary": {
            "percent_covered": overrides.get("core_other", (92.0, 50))[0],
            "num_statements": overrides.get("core_other", (92.0, 50))[1],
        }
    }
    files["src/origintrace/api/main.py"] = {
        "summary": {
            "percent_covered": overrides.get("other", (88.0, 100))[0],
            "num_statements": overrides.get("other", (88.0, 100))[1],
            "covered_lines": overrides.get("other", (88.0, 100))[0],
        }
    }
    files["src/origintrace/__init__.py"] = {
        "summary": {"percent_covered": 0.0, "num_statements": 0}
    }
    return {"files": files, "totals": {"percent_covered": 92.0}}


def test_evaluate_rules_and_normalization(monkeypatch) -> None:
    monkeypatch.setattr(
        coverage_gate.subprocess,
        "run",
        lambda *a, **kw: pytest.fail("subprocess.run must not be called"),
    )

    assert coverage_gate.evaluate(_sample_data()) == []

    # Backslash Windows paths normalize cleanly
    win_data = _sample_data()
    win_files = {
        k.replace("/", "\\"): v for k, v in win_data["files"].items()
    }
    win_data["files"] = win_files
    assert coverage_gate.evaluate(win_data) == []

    # Core file at 89% fails
    assert coverage_gate.evaluate(_sample_data({"core_other": (89.0, 50)}))

    # Critical file at 94% fails, 95% passes
    assert coverage_gate.evaluate(
        _sample_data({"origintrace/core/signing.py": (94.0, 100)})
    )
    assert (
        coverage_gate.evaluate(
            _sample_data({"origintrace/core/signing.py": (95.0, 100)})
        )
        == []
    )

    # Missing critical file fails
    missing = _sample_data()
    del missing["files"]["src/origintrace/core/chain.py"]
    assert any("chain.py" in v for v in coverage_gate.evaluate(missing))

    # Other aggregate below 85% fails
    assert any(
        "origintrace/other" in v
        for v in coverage_gate.evaluate(_sample_data({"other": (80.0, 100)}))
    )


def test_main_with_coverage_json(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        coverage_gate.subprocess,
        "run",
        lambda *a, **kw: pytest.fail("subprocess.run must not be called"),
    )

    ok_file = tmp_path / "ok.json"
    ok_file.write_text(json.dumps(_sample_data()), encoding="utf-8")
    assert coverage_gate.main(["--coverage-json", str(ok_file)]) == 0
    assert "Coverage gate: PASSED" in capsys.readouterr().out

    bad_file = tmp_path / "bad.json"
    bad_file.write_text(
        json.dumps(_sample_data({"origintrace/core/hashing.py": (90.0, 50)})),
        encoding="utf-8",
    )
    assert coverage_gate.main(["--coverage-json", str(bad_file)]) == 1
    assert "Coverage gate: FAILED" in capsys.readouterr().out

    assert coverage_gate.main(["--coverage-json", str(tmp_path / "nope.json")]) == 3
