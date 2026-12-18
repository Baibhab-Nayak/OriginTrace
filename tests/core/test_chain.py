"""Tests for pure provenance chain verification."""

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PIL import Image

from origintrace.core import chain
from origintrace.core.records import (
    build_record,
    compute_record_hash,
    create_signed_record,
    sign_record,
)
from origintrace.core.signing import generate_private_key, key_id_for_public_key

CHAIN_PY_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "src"
    / "origintrace"
    / "core"
    / "chain.py"
)
EXPECTED_LINK_KEYS = {
    "position",
    "record_id",
    "relationship",
    "registered_at",
    "registered_by",
    "file_sha256",
    "record_hash_valid",
    "signature_valid",
    "chain_link_valid",
    "trusted",
}
EXPECTED_RESULT_KEYS = {
    "chain_valid",
    "length",
    "root_record_id",
    "head_record_id",
    "links",
    "messages",
}


def _make_png(path: Path, color: tuple[int, int, int] = (10, 20, 30)) -> Path:
    Image.new("RGB", (20, 20), color=color).save(path, format="PNG")
    return path


def _make_chain(tmp_path: Path):
    key = generate_private_key()
    keys = {key_id_for_public_key(key.public_key()): key.public_key()}
    t0 = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)

    img1 = _make_png(tmp_path / "v1.png", color=(1, 2, 3))
    img2 = _make_png(tmp_path / "v2.png", color=(4, 5, 6))
    img3 = _make_png(tmp_path / "v3.png", color=(7, 8, 9))

    v1 = create_signed_record(img1, key, "alice", now=t0)
    v2 = create_signed_record(
        img2,
        key,
        "bob",
        relationship="edit",
        parent_envelope=v1,
        now=t0 + timedelta(seconds=10),
    )
    v3 = create_signed_record(
        img3,
        key,
        "carol",
        relationship="crop",
        parent_envelope=v2,
        now=t0 + timedelta(seconds=20),
    )
    return key, keys, [v1, v2, v3]


def test_single_original_and_three_version_chain(tmp_path: Path) -> None:
    """Verify single-link and multi-link chains plus branching."""
    key, keys, [v1, v2, v3] = _make_chain(tmp_path)
    resolver = lambda kid: keys.get(kid)  # noqa: E731

    res1 = chain.verify_chain([v1], resolver)
    assert res1.chain_valid is True
    assert res1.length == 1
    assert res1.root_record_id == res1.head_record_id == v1["record"]["record_id"]
    assert set(res1.links[0].keys()) == EXPECTED_LINK_KEYS
    assert res1.links[0]["trusted"] is True
    assert any("does not detect" in m.lower() for m in res1.messages)

    res3 = chain.verify_chain([v1, v2, v3], resolver)
    assert res3.chain_valid is True
    assert res3.length == 3
    assert [lnk["position"] for lnk in res3.links] == [1, 2, 3]
    assert [lnk["relationship"] for lnk in res3.links] == [
        "original",
        "edit",
        "crop",
    ]
    assert res3.head_record_id == v3["record"]["record_id"]
    assert set(res3.to_dict().keys()) == EXPECTED_RESULT_KEYS
    json.dumps(res3.to_dict(), allow_nan=False)

    # Branching: V2a and V2b both children of V1
    img2b = _make_png(tmp_path / "v2b.png", color=(99, 88, 77))
    v2b = create_signed_record(
        img2b, key, "dave", relationship="resize", parent_envelope=v1
    )
    assert chain.verify_chain([v1, v2], resolver).chain_valid is True
    assert chain.verify_chain([v1, v2b], resolver).chain_valid is True


def test_tampering_resign_and_broken_links(tmp_path: Path) -> None:
    """Verify tampering, recomputed hash, attacker re-sign, and link breaks."""
    key, keys, [v1, v2, v3] = _make_chain(tmp_path)
    resolver = lambda kid: keys.get(kid)  # noqa: E731

    # 1. Parent modified without recomputing hash or signature
    bad_v1 = copy.deepcopy(v1)
    bad_v1["record"]["registered_by"] = "mallory"
    res_mod = chain.verify_chain([bad_v1, v2, v3], resolver)
    assert res_mod.chain_valid is False
    assert res_mod.links[0]["record_hash_valid"] is False
    assert res_mod.links[0]["trusted"] is False
    assert res_mod.links[0]["registered_by"] is None
    assert res_mod.links[1]["chain_link_valid"] is False
    assert any("does not detect" in m.lower() for m in res_mod.messages)

    # 2. Parent modified AND record_hash recomputed, signature left alone
    rehash_v1 = copy.deepcopy(bad_v1)
    rehash_v1["record_hash"] = compute_record_hash(rehash_v1["record"])
    res_rehash = chain.verify_chain([rehash_v1, v2, v3], resolver)
    assert res_rehash.chain_valid is False
    assert res_rehash.links[0]["signature_valid"] is False

    # 3. Attacker re-signs modified V1 with their own key known to resolver
    atk_key = generate_private_key()
    keys[key_id_for_public_key(atk_key.public_key())] = atk_key.public_key()
    atk_v1 = sign_record(bad_v1["record"], atk_key)
    res_atk = chain.verify_chain([atk_v1, v2, v3], resolver)
    assert res_atk.links[0]["trusted"] is True
    assert res_atk.links[1]["chain_link_valid"] is False
    assert res_atk.chain_valid is False

    # 4. Middle removed, reversed, swapped, duplicate, wrong parent, wrong pos
    assert chain.verify_chain([v1, v3], resolver).chain_valid is False
    assert chain.verify_chain([v3, v2, v1], resolver).chain_valid is False
    assert chain.verify_chain([v2, v1, v3], resolver).chain_valid is False
    assert chain.verify_chain([v1, v2, v2], resolver).chain_valid is False
    assert chain.verify_chain([v2], resolver).chain_valid is False

    other_img = _make_png(tmp_path / "other.png", color=(55, 66, 77))
    v1b = create_signed_record(other_img, key, "eve")
    v2_from_1b = create_signed_record(
        _make_png(tmp_path / "v2_1b.png", color=(11, 22, 33)),
        key,
        "eve",
        relationship="edit",
        parent_envelope=v1b,
    )
    assert chain.verify_chain([v1, v2_from_1b], resolver).chain_valid is False

    orig_rec = build_record(other_img, "eve", relationship="original")
    orig_in_pos2 = sign_record(orig_rec, key)
    assert chain.verify_chain([v1, orig_in_pos2], resolver).chain_valid is False


def test_signature_key_resolver_and_timestamps(tmp_path: Path) -> None:
    """Verify signature tamper, unknown/mismatched keys, and timestamp order."""
    key, keys, [v1, v2, _v3] = _make_chain(tmp_path)
    resolver = lambda kid: keys.get(kid)  # noqa: E731

    bad_sig_v2 = copy.deepcopy(v2)
    sig = bad_sig_v2["signature"]
    mid = len(sig) // 2
    bad_sig_v2["signature"] = (
        sig[:mid] + ("A" if sig[mid] != "A" else "B") + sig[mid + 1 :]
    )
    res_sig = chain.verify_chain([v1, bad_sig_v2], resolver)
    assert res_sig.chain_valid is False
    assert res_sig.links[1]["signature_valid"] is False

    assert chain.verify_chain([v1, v2], lambda _kid: None).chain_valid is False

    wrong_key = generate_private_key().public_key()
    assert (
        chain.verify_chain([v1, v2], lambda _kid: wrong_key).chain_valid
        is False
    )

    t0 = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    img_a = _make_png(tmp_path / "ta.png", color=(1, 1, 1))
    img_b = _make_png(tmp_path / "tb.png", color=(2, 2, 2))
    p = create_signed_record(img_a, key, "alice", now=t0)
    c_earlier = create_signed_record(
        img_b,
        key,
        "alice",
        relationship="edit",
        parent_envelope=p,
        now=t0 - timedelta(seconds=1),
    )
    c_equal = create_signed_record(
        img_b,
        key,
        "alice",
        relationship="edit",
        parent_envelope=p,
        now=t0,
    )
    assert chain.verify_chain([p, c_earlier], resolver).chain_valid is False
    assert chain.verify_chain([p, c_equal], resolver).chain_valid is True


def test_malformed_depth_immutability_purity_and_gps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify malformed inputs, MAX_CHAIN_DEPTH, immutability, purity, and GPS."""
    key, keys, [v1, _v2, _v3] = _make_chain(tmp_path)
    resolver = lambda kid: keys.get(kid)  # noqa: E731

    missing_key = copy.deepcopy(v1)
    del missing_key["signature"]
    bad_schema = copy.deepcopy(v1)
    bad_schema["record"]["schema_version"] = 2
    extra_key = copy.deepcopy(v1)
    extra_key["extra"] = 1
    wrong_type = copy.deepcopy(v1)
    wrong_type["record_hash"] = 123

    for bad_input in (
        None,
        "text",
        5,
        {},
        [],
        [None],
        [1, 2],
        [{}],
        [missing_key],
        [bad_schema],
        [extra_key],
        [wrong_type],
    ):
        res = chain.verify_chain(bad_input, resolver)
        assert res.chain_valid is False
        json.dumps(res.to_dict(), allow_nan=False)

    # Depth limit test with monkeypatched MAX_CHAIN_DEPTH = 5
    monkeypatch.setattr(chain, "MAX_CHAIN_DEPTH", 5)
    small_img = _make_png(tmp_path / "depth.png")
    depth_chain = [create_signed_record(small_img, key, "alice")]
    for _ in range(5):
        depth_chain.append(
            create_signed_record(
                small_img,
                key,
                "alice",
                relationship="edit",
                parent_envelope=depth_chain[-1],
            )
        )
    assert chain.verify_chain(depth_chain[:5], resolver).chain_valid is True
    res_too_deep = chain.verify_chain(depth_chain, resolver)
    assert res_too_deep.chain_valid is False
    assert res_too_deep.links == []

    # Input immutability
    snapshot = copy.deepcopy(depth_chain[:3])
    chain.verify_chain(depth_chain[:3], resolver)
    assert depth_chain[:3] == snapshot

    # Purity check
    source = CHAIN_PY_PATH.read_text(encoding="utf-8")
    for forbidden in ("origintrace.db", "keymanager", "service", "versions"):
        assert forbidden not in source

    # GPS safety
    gps_jpg = tmp_path / "gps.jpg"
    exif = Image.Exif()
    exif[0x010F] = "Cam"
    exif[0x8825] = {1: "N", 2: (12.0, 34.0, 56.0), 3: "E", 4: (78.0, 9.0, 10.0)}
    Image.new("RGB", (20, 20)).save(gps_jpg, format="JPEG", exif=exif)
    gps_env = create_signed_record(gps_jpg, key, "alice")
    gps_res = chain.verify_chain([gps_env], resolver)
    serialized = json.dumps(gps_res.to_dict(), allow_nan=False)
    for coord in ("12.0", "34.0", "56.0", "78.0"):
        assert coord not in serialized
