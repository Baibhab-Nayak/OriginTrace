"""Unit tests for Unicode normalization and label validation."""

import pytest

from origintrace.api.errors import ApiError
from origintrace.api.validation import clean_label


def test_clean_label_normalization_and_valid_unicode() -> None:
    """Verify NFC normalization, stripping, CJK, emoji, and ZWJ sequences."""
    assert clean_label("  e\u0301  ", field="registered_by", max_length=50) == "\u00e9"
    assert (
        clean_label("  Zoë 日本語 🙂 ", field="registered_by", max_length=50)
        == "Zoë 日本語 🙂"
    )
    family_zwj = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
    assert (
        clean_label(family_zwj, field="registered_by", max_length=50)
        == family_zwj
    )


def test_clean_label_newlines_in_notes_only() -> None:
    """Verify newlines are rejected by default and normalized in notes."""
    with pytest.raises(ApiError) as exc_info:
        clean_label("line1\nline2", field="registered_by", max_length=50)
    assert exc_info.value.status_code == 422

    assert (
        clean_label(
            "line1\r\nline2\rline3",
            field="note",
            max_length=50,
            min_length=0,
            allow_newlines=True,
        )
        == "line1\nline2\nline3"
    )


@pytest.mark.parametrize(
    "bad_value",
    [
        "abc\x00def",
        "abc\tdef",
        "abc\u202edef",
        "abc\u200bdef",
        "abc\ufeffdef",
        "abc\u2066def",
    ],
)
def test_clean_label_rejects_disallowed_chars_without_echoing(
    bad_value: str,
) -> None:
    """Verify control, zero-width, and bidi-override chars raise 422 safely."""
    with pytest.raises(ApiError) as exc_info:
        clean_label(bad_value, field="registered_by", max_length=100)
    assert exc_info.value.status_code == 422
    assert bad_value not in exc_info.value.message


def test_clean_label_length_bounds() -> None:
    """Verify min_length and max_length checks."""
    with pytest.raises(ApiError) as exc_short:
        clean_label("   ", field="registered_by", max_length=10, min_length=1)
    assert exc_short.value.status_code == 422

    with pytest.raises(ApiError) as exc_long:
        clean_label("a" * 11, field="registered_by", max_length=10, min_length=1)
    assert exc_long.value.status_code == 422
    assert "aaaaaaaaaaa" not in exc_long.value.message
