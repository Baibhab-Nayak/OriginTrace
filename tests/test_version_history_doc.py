"""Tests verifying docs/version-history.md covers required concepts and terms."""

from pathlib import Path

from origintrace.core.records import RELATIONSHIPS

DOC_PATH = Path(__file__).resolve().parent.parent / "docs" / "version-history.md"


def test_version_history_doc_contains_required_terms() -> None:
    """Verify version-history.md exists and documents all required phrases/terms."""
    assert DOC_PATH.exists()
    text = DOC_PATH.read_text(encoding="utf-8")
    lower = text.lower()

    for phrase in (
        "declared",
        "does not detect",
        "branch",
        "same user",
        "identical",
        "provenance",
    ):
        assert phrase in lower

    for rel in RELATIONSHIPS:
        assert f"`{rel}`" in text
