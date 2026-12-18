"""Image validation and metadata extraction using Pillow."""

import math
import os
import warnings
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image, UnidentifiedImageError
from PIL.TiffImagePlugin import IFDRational

SUPPORTED_FORMATS: dict[str, str] = {
    "JPEG": "image/jpeg",
    "PNG": "image/png",
    "WEBP": "image/webp",
}

_EXIF_IFD_TAG = 0x8769
_GPS_IFD_TAG = 0x8825
_SKIP_TAG_IDS = {_EXIF_IFD_TAG, _GPS_IFD_TAG}
_SKIP_TAG_NAMES = {"MakerNote", "PrintImageMatching", "GPSInfo", "ExifOffset"}


class MetadataError(Exception):
    """Base exception for image metadata extraction errors."""


class UnsupportedImageError(MetadataError):
    """Raised when a file is not a supported, readable image."""


def _sanitize_value(value: Any) -> Any:
    """Convert an EXIF value into a JSON-safe primitive or list."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return None if (math.isnan(value) or math.isinf(value)) else value
    if isinstance(value, IFDRational):
        try:
            numeric = float(value)
        except (ZeroDivisionError, ValueError, OverflowError):
            return None
        return None if (math.isnan(numeric) or math.isinf(numeric)) else numeric
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_value(item)
            for item in value
            if not isinstance(item, (bytes, bytearray, memoryview))
        ]
    return str(value).replace("\x00", "")


def _extract_exif(image: Image.Image) -> tuple[bool, bool, dict[str, Any]]:
    """Extract sanitized EXIF tags and GPS presence without leaking GPS values."""
    try:
        raw_exif = image.getexif()
        if not raw_exif:
            return False, False, {}

        has_gps = False
        try:
            has_gps = _GPS_IFD_TAG in raw_exif or bool(raw_exif.get_ifd(_GPS_IFD_TAG))
        except Exception:
            has_gps = _GPS_IFD_TAG in raw_exif

        cleaned: dict[str, Any] = {}

        def _collect(mapping: Mapping[int, Any]) -> None:
            for tag_id, value in mapping.items():
                if tag_id in _SKIP_TAG_IDS:
                    continue
                tag_name = str(ExifTags.TAGS.get(tag_id, tag_id))
                if tag_name in _SKIP_TAG_NAMES or "GPS" in tag_name.upper():
                    continue
                if isinstance(value, (bytes, bytearray, memoryview)):
                    continue
                cleaned[tag_name] = _sanitize_value(value)

        _collect(raw_exif)
        exif_sub = raw_exif.get_ifd(_EXIF_IFD_TAG)
        if exif_sub:
            _collect(exif_sub)
    except Exception:
        return False, False, {}

    has_exif = bool(cleaned) or has_gps
    return has_exif, has_gps, cleaned


def extract_image_metadata(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Validate an image file and extract format, dimensions, and safe EXIF data."""
    file_path = Path(path)
    file_size = file_path.stat().st_size
    if file_size == 0:
        raise UnsupportedImageError("Image file is empty.")

    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)

        try:
            with Image.open(file_path) as probe:
                detected_format = probe.format
                probe.verify()
        except (
            UnidentifiedImageError,
            Image.DecompressionBombError,
            Image.DecompressionBombWarning,
            OSError,
            SyntaxError,
            ValueError,
            EOFError,
        ) as exc:
            raise UnsupportedImageError(
                f"File is not a valid readable image: {exc}"
            ) from exc

        if detected_format not in SUPPORTED_FORMATS:
            raise UnsupportedImageError(
                f"Unsupported image format: {detected_format or 'unknown'}"
            )

        try:
            with Image.open(file_path) as image:
                image_format = image.format
                if image_format not in SUPPORTED_FORMATS:
                    raise UnsupportedImageError(
                        f"Unsupported image format: {image_format or 'unknown'}"
                    )
                width, height = image.size
                mode = image.mode
                has_exif, has_gps, exif = _extract_exif(image)
        except UnsupportedImageError:
            raise
        except (
            UnidentifiedImageError,
            Image.DecompressionBombError,
            Image.DecompressionBombWarning,
            OSError,
            SyntaxError,
            ValueError,
            EOFError,
        ) as exc:
            raise UnsupportedImageError(
                f"Failed to read image metadata: {exc}"
            ) from exc

    return {
        "format": image_format,
        "mime_type": SUPPORTED_FORMATS[image_format],
        "width": int(width),
        "height": int(height),
        "mode": mode,
        "file_size": int(file_size),
        "has_exif": has_exif,
        "has_gps": has_gps,
        "exif": exif,
    }
