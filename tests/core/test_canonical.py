"""Tests for deterministic canonical JSON serialization."""

import datetime
import json
from pathlib import Path

import pytest

from origintrace.core.canonical import canonical_json_bytes, canonical_json_str


def test_key_order_independence() -> None:
    """Verify dicts with identical content in different key orders match."""
    assert canonical_json_bytes({"b": 1, "a": 2}) == canonical_json_bytes(
        {"a": 2, "b": 1}
    )


def test_known_vector() -> None:
    """Verify known canonical JSON byte output."""
    payload = {"b": 1, "a": [True, None, "x"]}
    assert canonical_json_bytes(payload) == b'{"a":[true,null,"x"],"b":1}'


def test_nested_dicts_sorted_at_every_level() -> None:
    """Verify nested dictionaries are sorted recursively."""
    payload = {"z": {"d": 4, "c": 3}, "a": {"y": {"b": 2, "a": 1}, "x": 0}}
    assert (
        canonical_json_str(payload)
        == '{"a":{"x":0,"y":{"a":1,"b":2}},"z":{"c":3,"d":4}}'
    )


def test_list_order_preserved() -> None:
    """Verify list element ordering is never sorted."""
    payload = {"items": [3, 1, 2, "b", "a"]}
    assert canonical_json_str(payload) == '{"items":[3,1,2,"b","a"]}'


def test_no_spaces_or_newlines_outside_strings() -> None:
    """Verify separators contain no whitespace outside string values."""
    payload = {"b": [1, 2, 3], "a": {"k": True, "m": None}}
    encoded = canonical_json_str(payload)
    assert " " not in encoded
    assert "\n" not in encoded
    assert "\t" not in encoded


def test_non_ascii_utf8_no_escapes() -> None:
    """Verify non-ASCII text is emitted as raw UTF-8 without \\uXXXX escapes."""
    payload = {"jp": "日本", "fr": "café"}
    raw_bytes = canonical_json_bytes(payload)
    raw_str = canonical_json_str(payload)

    assert b"\\u" not in raw_bytes
    assert "\\u" not in raw_str
    assert "café".encode("utf-8") in raw_bytes
    assert "日本".encode("utf-8") in raw_bytes


def test_round_trip_mixed_nested() -> None:
    """Verify json.loads of canonical output equals the original input."""
    payload = {
        "name": "café",
        "count": 42,
        "ratio": 0.25,
        "active": True,
        "empty": None,
        "tags": ["b", "a", 1, False],
        "meta": {"z": [1, 2], "a": {"nested": "日本"}},
    }
    assert json.loads(canonical_json_str(payload)) == payload
    assert json.loads(canonical_json_bytes(payload).decode("utf-8")) == payload


def test_true_and_one_differ() -> None:
    """Verify boolean True and integer 1 produce distinct canonical output."""
    assert canonical_json_bytes({"a": True}) != canonical_json_bytes({"a": 1})


def test_one_and_one_point_zero_differ() -> None:
    """Verify integer 1 and float 1.0 produce distinct canonical output."""
    assert canonical_json_bytes({"a": 1}) != canonical_json_bytes({"a": 1.0})


def test_str_equals_decoded_bytes() -> None:
    """Verify canonical_json_str matches canonical_json_bytes decoded as UTF-8."""
    payload = {"b": "café", "a": [1, True, None, "日本"]}
    assert canonical_json_str(payload) == canonical_json_bytes(payload).decode("utf-8")


def test_tuple_treated_as_list() -> None:
    """Verify tuples serialize identically to lists without mutating input."""
    payload = {"pair": (1, "two")}
    assert canonical_json_str(payload) == '{"pair":[1,"two"]}'


@pytest.mark.parametrize("bad_key", [1, 1.5, True, None, (1, 2)])
def test_non_str_dict_key_raises_type_error(bad_key: object) -> None:
    """Verify non-string dict keys raise TypeError."""
    with pytest.raises(TypeError):
        canonical_json_bytes({bad_key: "value"})  # type: ignore[dict-item]


@pytest.mark.parametrize("bad_float", [float("nan"), float("inf"), float("-inf")])
def test_nan_and_inf_raise_value_error(bad_float: float) -> None:
    """Verify NaN and infinity floats raise ValueError."""
    with pytest.raises(ValueError):
        canonical_json_bytes({"v": bad_float})


@pytest.mark.parametrize(
    ("bad_value", "expected_name"),
    [
        (b"bytes", "bytes"),
        ({1, 2}, "set"),
        (datetime.date(2026, 12, 14), "date"),
        (Path("file.png"), "Path"),
    ],
)
def test_unsupported_types_raise_type_error(
    bad_value: object, expected_name: str
) -> None:
    """Verify unsupported types raise TypeError naming the offending type."""
    with pytest.raises(TypeError, match=expected_name):
        canonical_json_bytes({"bad": bad_value})


def test_circular_reference_raises_value_error() -> None:
    """Verify circular references in lists or dicts raise ValueError."""
    cyclic_list: list[object] = []
    cyclic_list.append(cyclic_list)
    with pytest.raises(ValueError):
        canonical_json_bytes(cyclic_list)

    cyclic_dict: dict[str, object] = {}
    cyclic_dict["self"] = cyclic_dict
    with pytest.raises(ValueError):
        canonical_json_bytes(cyclic_dict)


def test_lone_surrogate_raises_value_error() -> None:
    """Verify strings that cannot be encoded as UTF-8 raise ValueError."""
    with pytest.raises(ValueError):
        canonical_json_bytes({"bad": "\ud800"})
    with pytest.raises(ValueError):
        canonical_json_bytes({"\ud800": "bad"})
