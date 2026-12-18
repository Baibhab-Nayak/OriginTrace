"""Tests for .github/workflows/ci.yml."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_ci_workflow_exists_and_runs_core_checks() -> None:
    ci_path = ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file()
    text = ci_path.read_text(encoding="utf-8")

    assert "actions/checkout@" in text
    assert "actions/setup-python@" in text
    assert "actions/setup-node@" in text
    assert "ruff check ." in text
    assert "black --check ." in text
    assert "pytest --cov=origintrace" in text
    assert "python scripts/scan_secrets.py" in text
    assert "npm ci" in text
    assert "npm run check" in text
    assert "curl" not in text
    assert "wget" not in text
