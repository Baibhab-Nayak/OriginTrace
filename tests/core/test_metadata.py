"""Tests for image validation and metadata extraction."""

import json
import os
from pathlib import Path

import pytest
from PIL import Image

from origintrace.core.metadata import (
    SUPPORTED_FORMATS,
    MetadataError,
    UnsupportedImageError,
    extract_image_metadata,
)

EXPECTED_KEYS = {
    "format",
    "mime_type",
    "width",
    "height",
    "mode",
    "file_size",
    "has_exif",
    "has_gps",
    "exif",
}


def test_png_rgb_metadata(tmp_path: Path) -> None:
    """Verify metadata extraction for a plain 40x30 RGB PNG."""
    image_path = tmp_path / "plain.png"
    Image.new("RGB", (40, 30), color=(10, 20, 30)).save(image_path, format="PNG")

    result = extract_image_metadata(image_path)

    assert set(result.keys()) == EXPECTED_KEYS
    assert result["format"] == "PNG"
    assert result["mime_type"] == SUPPORTED_FORMATS["PNG"]
    assert result["width"] == 40
    assert result["height"] == 30
    assert result["mode"] == "RGB"
    assert result["file_size"] == os.path.getsize(image_path)
    assert result["has_exif"] is False
    assert result["has_gps"] is False
    assert result["exif"] == {}
    json.dumps(result, allow_nan=False)


def test_jpeg_and_webp_formats(tmp_path: Path) -> None:
    """Verify format and mime_type for JPEG and WEBP images."""
    jpeg_path = tmp_path / "sample.jpg"
    webp_path = tmp_path / "sample.webp"
    Image.new("RGB", (16, 12), color=(255, 0, 0)).save(jpeg_path, format="JPEG")
    Image.new("RGB", (24, 18), color=(0, 255, 0)).save(webp_path, format="WEBP")

    jpeg_meta = extract_image_metadata(jpeg_path)
    webp_meta = extract_image_metadata(webp_path)

    assert jpeg_meta["format"] == "JPEG"
    assert jpeg_meta["mime_type"] == "image/jpeg"
    assert webp_meta["format"] == "WEBP"
    assert webp_meta["mime_type"] == "image/webp"


def test_jpeg_with_exif_tags(tmp_path: Path) -> None:
    """Verify Make, Model, DateTime, and Software EXIF tags are extracted."""
    image_path = tmp_path / "with_exif.jpg"
    exif = Image.Exif()
    exif[0x010F] = "Canon"  # Make
    exif[0x0110] = "EOS R5"  # Model
    exif[0x0132] = "2026:12:14 10:00:00"  # DateTime
    exif[0x0131] = "OriginTraceTest 1.0"  # Software

    Image.new("RGB", (32, 32), color=(100, 150, 200)).save(
        image_path, format="JPEG", exif=exif
    )

    result = extract_image_metadata(image_path)

    assert result["has_exif"] is True
    assert result["has_gps"] is False
    assert result["exif"]["Make"] == "Canon"
    assert result["exif"]["Model"] == "EOS R5"
    assert result["exif"]["DateTime"] == "2026:12:14 10:00:00"
    assert result["exif"]["Software"] == "OriginTraceTest 1.0"
    json.dumps(result, allow_nan=False)


def test_jpeg_with_gps_strips_coordinates(tmp_path: Path) -> None:
    """Verify GPS presence is reported while all GPS values are stripped."""
    image_path = tmp_path / "with_gps.jpg"
    exif = Image.Exif()
    exif[0x010F] = "Nikon"
    exif[0x8825] = {
        1: "N",
        2: (12.0, 34.0, 56.0),
        3: "E",
        4: (78.0, 9.0, 10.0),
    }

    Image.new("RGB", (32, 32), color=(50, 60, 70)).save(
        image_path, format="JPEG", exif=exif
    )

    result = extract_image_metadata(image_path)
    serialized = json.dumps(result, allow_nan=False)

    assert result["has_exif"] is True
    assert result["has_gps"] is True
    assert all("GPS" not in key.upper() for key in result["exif"])
    for forbidden in ("12.0", "34.0", "56.0", "78.0"):
        assert forbidden not in serialized


def test_content_based_format_detection(tmp_path: Path) -> None:
    """Verify format is detected from file contents rather than extension."""
    disguised_path = tmp_path / "disguised.jpg"
    Image.new("RGB", (20, 20)).save(disguised_path, format="PNG")

    result = extract_image_metadata(disguised_path)

    assert result["format"] == "PNG"
    assert result["mime_type"] == "image/png"


def test_text_file_named_jpg_raises_unsupported(tmp_path: Path) -> None:
    """Verify a text file with a .jpg extension raises UnsupportedImageError."""
    bad_path = tmp_path / "photo.jpg"
    bad_path.write_text("not an image", encoding="utf-8")

    with pytest.raises(UnsupportedImageError):
        extract_image_metadata(bad_path)


def test_empty_file_raises_unsupported(tmp_path: Path) -> None:
    """Verify an empty file raises UnsupportedImageError."""
    empty_path = tmp_path / "empty.png"
    empty_path.write_bytes(b"")

    with pytest.raises(UnsupportedImageError):
        extract_image_metadata(empty_path)


def test_truncated_png_raises_unsupported(tmp_path: Path) -> None:
    """Verify a truncated PNG raises UnsupportedImageError."""
    valid_path = tmp_path / "valid.png"
    truncated_path = tmp_path / "truncated.png"
    Image.new("RGB", (64, 64), color=(12, 34, 56)).save(valid_path, format="PNG")
    raw = valid_path.read_bytes()
    truncated_path.write_bytes(raw[: len(raw) // 2])

    with pytest.raises(UnsupportedImageError):
        extract_image_metadata(truncated_path)


def test_bmp_raises_unsupported(tmp_path: Path) -> None:
    """Verify an unsupported image format like BMP raises UnsupportedImageError."""
    bmp_path = tmp_path / "image.bmp"
    Image.new("RGB", (10, 10)).save(bmp_path, format="BMP")

    with pytest.raises(UnsupportedImageError):
        extract_image_metadata(bmp_path)
    assert issubclass(UnsupportedImageError, MetadataError)


def test_missing_path_raises_file_not_found(tmp_path: Path) -> None:
    """Verify a missing file path raises FileNotFoundError."""
    with pytest.raises(FileNotFoundError):
        extract_image_metadata(tmp_path / "missing.png")


def test_input_file_bytes_unchanged(tmp_path: Path) -> None:
    """Verify extraction does not modify the input file."""
    image_path = tmp_path / "immutable.png"
    Image.new("RGB", (25, 25), color=(9, 8, 7)).save(image_path, format="PNG")
    before = image_path.read_bytes()

    extract_image_metadata(image_path)

    after = image_path.read_bytes()
    assert before == after
