"""Tests for repository release documentation."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN_CLAIMS = ("tamper-proof", "unforgeable", "military-grade", "100%")


def test_readme_contains_required_sections_and_limitations() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "# OriginTrace" in readme
    assert "What it is not" in readme
    assert (
        "OriginTrace does not detect fake or AI-generated images." in readme
    )
    assert "Quick start" in readme
    assert "docs/deployment.md" in readme
    assert "Baibhab-Nayak" in readme

    lower = readme.lower()
    for word in FORBIDDEN_CLAIMS:
        assert word not in lower


def test_security_contributing_and_changelog_exist() -> None:
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "thebaibhab@gmail.com" in security
    for word in FORBIDDEN_CLAIMS:
        assert word not in security.lower()

    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "scripts/check.py" in contributing
    assert "npm run check" in contributing
    assert "Baibhab-Nayak" in contributing

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "0.1.0" in changelog
