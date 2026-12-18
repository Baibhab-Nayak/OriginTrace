"""Strict Unicode input normalization and label validation for API inputs."""

import unicodedata

from origintrace.api.errors import ApiError

_DISALLOWED_FORMAT_CHARS = frozenset(
    {
        "\u200b",  # zero-width space
        "\u200e",  # left-to-right mark
        "\u200f",  # right-to-left mark
        "\u202a",  # left-to-right embedding
        "\u202b",  # right-to-left embedding
        "\u202c",  # pop directional formatting
        "\u202d",  # left-to-right override
        "\u202e",  # right-to-left override
        "\u2060",  # word joiner
        "\u2066",  # left-to-right isolate
        "\u2067",  # right-to-left isolate
        "\u2068",  # first strong isolate
        "\u2069",  # pop directional isolate
        "\ufeff",  # BOM / zero-width no-break space
    }
)


def clean_label(
    value: str,
    *,
    field: str,
    max_length: int,
    min_length: int = 1,
    allow_newlines: bool = False,
) -> str:
    """Normalize, strip, and validate user-supplied text labels."""
    normalized = unicodedata.normalize("NFC", value)
    if allow_newlines:
        normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")

    cleaned = normalized.strip()

    for ch in cleaned:
        cat = unicodedata.category(ch)
        if cat == "Cs" or ch in _DISALLOWED_FORMAT_CHARS:
            raise ApiError(
                status_code=422,
                code="validation_error",
                message=f"{field} contains characters that are not allowed.",
            )
        if cat == "Cc" and not (allow_newlines and ch == "\n"):
            raise ApiError(
                status_code=422,
                code="validation_error",
                message=f"{field} contains characters that are not allowed.",
            )

    if len(cleaned) < min_length or len(cleaned) > max_length:
        raise ApiError(
            status_code=422,
            code="validation_error",
            message=(
                f"{field} must be between {min_length} and "
                f"{max_length} characters."
            ),
        )

    return cleaned
