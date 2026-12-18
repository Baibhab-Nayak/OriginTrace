"""Tests verifying docs/record-format.md documents all keys and outcomes."""

from pathlib import Path

from PIL import Image

from origintrace.core.records import build_record
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    OUTCOME_NO_MATCH,
)

DOC_PATH = Path(__file__).resolve().parent.parent / "docs" / "record-format.md"


def test_record_format_doc_covers_all_keys_and_outcomes(tmp_path: Path) -> None:
    """Verify record-format.md documents every record key, envelope key, and outcome."""
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    doc_lower = doc_text.lower()

    img_path = tmp_path / "sample.png"
    Image.new("RGB", (16, 16)).save(img_path, format="PNG")
    sample_record = build_record(img_path, "doc-check")

    for key in sample_record:
        assert f"`{key}`" in doc_text

    for env_key in ("record", "record_hash", "signature", "public_key_id"):
        assert f"`{env_key}`" in doc_text

    for outcome in (OUTCOME_EXACT_MATCH, OUTCOME_NO_MATCH, OUTCOME_INSUFFICIENT):
        assert outcome in doc_text

    assert "not confirm" in doc_lower
    assert "schema_version" in doc_lower
