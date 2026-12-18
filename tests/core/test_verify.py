"""Tests for provenance envelope and file verification."""

import copy
import json
from pathlib import Path

import pytest
from PIL import Image

from origintrace.core.records import compute_record_hash, create_signed_record
from origintrace.core.signing import generate_private_key
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    OUTCOME_NO_MATCH,
    verify_file_against_envelope,
    verify_hash_against_envelope,
)

EXPECTED_RESULT_KEYS = {
    "outcome",
    "file_hash_matches",
    "signature_valid",
    "record_hash_valid",
    "chain_valid",
    "record_id",
    "messages",
}


def _make_png(path: Path, color: tuple[int, int, int] = (10, 20, 30)) -> Path:
    Image.new("RGB", (32, 32), color=color).save(path, format="PNG")
    return path


def _assert_result_shape(result_dict: dict[str, object]) -> None:
    assert set(result_dict.keys()) == EXPECTED_RESULT_KEYS
    messages = result_dict["messages"]
    assert isinstance(messages, list)
    assert len(messages) >= 1
    assert all(isinstance(msg, str) for msg in messages)
    json.dumps(result_dict, allow_nan=False)


def test_exact_match_untouched_file(tmp_path: Path) -> None:
    """Verify untouched file produces exact_match and all positive flags."""
    img = _make_png(tmp_path / "original.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    result = verify_file_against_envelope(img, envelope, key.public_key())

    assert result.outcome == OUTCOME_EXACT_MATCH
    assert result.file_hash_matches is True
    assert result.signature_valid is True
    assert result.record_hash_valid is True
    assert result.chain_valid is None
    assert result.record_id == envelope["record"]["record_id"]
    assert "not confirm" in " ".join(result.messages).lower()
    _assert_result_shape(result.to_dict())


def test_one_byte_changed_returns_no_match(tmp_path: Path) -> None:
    """Verify modifying one byte returns no_match while signature stays valid."""
    img = _make_png(tmp_path / "original.png")
    modified = tmp_path / "modified.png"
    modified.write_bytes(img.read_bytes() + b"\x00")

    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    result = verify_file_against_envelope(modified, envelope, key.public_key())

    assert result.outcome == OUTCOME_NO_MATCH
    assert result.file_hash_matches is False
    assert result.signature_valid is True
    assert result.record_hash_valid is True
    assert "not mean" in " ".join(result.messages).lower()
    _assert_result_shape(result.to_dict())


def test_tampered_record_without_recomputing_hash(tmp_path: Path) -> None:
    """Verify tampering record alone fails both record_hash and signature."""
    img = _make_png(tmp_path / "original.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    tampered = copy.deepcopy(envelope)
    tampered["record"]["registered_by"] = "mallory"

    result = verify_file_against_envelope(img, tampered, key.public_key())

    assert result.outcome == OUTCOME_INSUFFICIENT
    assert result.record_hash_valid is False
    assert result.signature_valid is False
    _assert_result_shape(result.to_dict())


def test_tampered_record_with_recomputed_hash(tmp_path: Path) -> None:
    """Verify recomputing record_hash without re-signing still fails signature."""
    img = _make_png(tmp_path / "original.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    tampered = copy.deepcopy(envelope)
    tampered["record"]["registered_by"] = "mallory"
    tampered["record_hash"] = compute_record_hash(tampered["record"])

    result = verify_file_against_envelope(img, tampered, key.public_key())

    assert result.outcome == OUTCOME_INSUFFICIENT
    assert result.record_hash_valid is True
    assert result.signature_valid is False
    _assert_result_shape(result.to_dict())


def test_tampered_signature_wrong_key_and_wrong_key_id(tmp_path: Path) -> None:
    """Verify altered signature, wrong public key, and altered key_id fail."""
    img = _make_png(tmp_path / "original.png")
    key = generate_private_key()
    other_key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    bad_sig = copy.deepcopy(envelope)
    sig = bad_sig["signature"]
    bad_sig["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    res_sig = verify_file_against_envelope(img, bad_sig, key.public_key())
    assert res_sig.outcome == OUTCOME_INSUFFICIENT
    assert res_sig.signature_valid is False

    res_key = verify_file_against_envelope(img, envelope, other_key.public_key())
    assert res_key.outcome == OUTCOME_INSUFFICIENT
    assert res_key.signature_valid is False

    bad_key_id = copy.deepcopy(envelope)
    bad_key_id["public_key_id"] = "0000000000000000"
    res_key_id = verify_file_against_envelope(img, bad_key_id, key.public_key())
    assert res_key_id.outcome == OUTCOME_INSUFFICIENT
    assert res_key_id.signature_valid is False


def test_malformed_envelopes_return_insufficient_without_raising(
    tmp_path: Path,
) -> None:
    """Verify malformed envelopes never raise and return insufficient_provenance."""
    img = _make_png(tmp_path / "original.png")
    key = generate_private_key()
    valid = create_signed_record(img, key, "alice")

    missing_key = copy.deepcopy(valid)
    del missing_key["signature"]

    extra_key = copy.deepcopy(valid)
    extra_key["unexpected"] = "value"

    wrong_types = copy.deepcopy(valid)
    wrong_types["record_hash"] = 12345

    bad_schema = copy.deepcopy(valid)
    bad_schema["record"]["schema_version"] = 2

    cases: list[object] = [
        missing_key,
        extra_key,
        wrong_types,
        bad_schema,
        None,
        [],
        "not a dict",
        {},
    ]
    for bad_env in cases:
        result = verify_file_against_envelope(img, bad_env, key.public_key())
        assert result.outcome == OUTCOME_INSUFFICIENT
        assert result.file_hash_matches is False
        assert result.signature_valid is False
        assert result.record_hash_valid is False
        _assert_result_shape(result.to_dict())


def test_json_round_trip_with_reordered_keys_verifies(tmp_path: Path) -> None:
    """Verify envelope with reordered keys after JSON round-trip still passes."""
    img = _make_png(tmp_path / "roundtrip.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    reloaded = json.loads(json.dumps(envelope, allow_nan=False))
    reloaded["record"] = dict(reversed(list(reloaded["record"].items())))

    result = verify_file_against_envelope(img, reloaded, key.public_key())
    assert result.outcome == OUTCOME_EXACT_MATCH


def test_verify_hash_against_envelope_and_validation(tmp_path: Path) -> None:
    """Verify direct hash checking, uppercase acceptance, and bad hash errors."""
    img = _make_png(tmp_path / "hashcheck.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")
    file_hash = envelope["record"]["file_sha256"]

    res_lower = verify_hash_against_envelope(
        file_hash, envelope, key.public_key()
    )
    res_upper = verify_hash_against_envelope(
        file_hash.upper(), envelope, key.public_key()
    )
    assert res_lower.outcome == OUTCOME_EXACT_MATCH
    assert res_upper.outcome == OUTCOME_EXACT_MATCH

    for bad_hash in ("abc", "", "a" * 63):
        with pytest.raises(ValueError):
            verify_hash_against_envelope(bad_hash, envelope, key.public_key())


def test_missing_file_raises_file_not_found(tmp_path: Path) -> None:
    """Verify missing file raises FileNotFoundError."""
    img = _make_png(tmp_path / "exists.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")

    with pytest.raises(FileNotFoundError):
        verify_file_against_envelope(
            tmp_path / "missing.png", envelope, key.public_key()
        )


def test_different_registered_image_returns_no_match(tmp_path: Path) -> None:
    """Verify image A against image B's valid envelope produces no_match."""
    img_a = _make_png(tmp_path / "a.png", color=(1, 2, 3))
    img_b = _make_png(tmp_path / "b.png", color=(200, 100, 50))
    key = generate_private_key()

    _ = create_signed_record(img_a, key, "alice")
    env_b = create_signed_record(img_b, key, "alice")

    result = verify_file_against_envelope(img_a, env_b, key.public_key())
    assert result.outcome == OUTCOME_NO_MATCH
