"""Deterministic canonical JSON serialization.

Limitations:
(a) Floats are serialised using Python's repr rules, so 1.0 stays "1.0" and is
    NOT equal to 1; records that must be verified by other programming
    languages should avoid floats.
(b) This is a simple deterministic format, not a full implementation of
    RFC 8785.
"""

import json
import math
from typing import Any


def _validate_str(value: str) -> None:
    """Ensure a string can be encoded as UTF-8."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"String is not valid UTF-8: {exc}") from exc


def _validate_value(value: Any, active_ids: set[int]) -> None:
    """Recursively validate types, dict keys, floats, UTF-8, and cycles."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(
                "NaN and infinity floats are not allowed in canonical JSON"
            )
        return
    if isinstance(value, str):
        _validate_str(value)
        return
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in active_ids:
            raise ValueError("Circular reference detected in canonical JSON input")
        active_ids.add(obj_id)
        try:
            for item in value:
                _validate_value(item, active_ids)
        finally:
            active_ids.remove(obj_id)
        return
    if isinstance(value, dict):
        obj_id = id(value)
        if obj_id in active_ids:
            raise ValueError("Circular reference detected in canonical JSON input")
        active_ids.add(obj_id)
        try:
            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError(
                        f"Dictionary keys must be str, got {type(key).__name__}"
                    )
                _validate_str(key)
                _validate_value(item, active_ids)
        finally:
            active_ids.remove(obj_id)
        return
    raise TypeError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def canonical_json_str(obj: Any) -> str:
    """Return the deterministic canonical JSON string representation of obj."""
    _validate_value(obj, set())
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(obj: Any) -> bytes:
    """Return the canonical UTF-8 JSON bytes representation of obj."""
    return canonical_json_str(obj).encode("utf-8")
