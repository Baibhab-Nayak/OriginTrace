"""Fast deterministic fuzz tests for OriginTrace core."""

import copy
import io
import os
import random
from pathlib import Path

from PIL import Image

from origintrace import cli
from origintrace.core import canonical, chain, metadata, records, signing, verify
from origintrace.core.hashing import sha256_bytes


def _fuzz_seed() -> int:
    return int(os.environ.get("ORIGINTRACE_FUZZ_SEED", "1337"))


def _rand_str(rng: random.Random, max_len: int = 16) -> str:
    alphabet = "abcXYZ012_-!@# \u00e9"
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, max_len)))


def _rand_json_val(rng: random.Random, depth: int = 0):
    if depth >= 3:
        return rng.choice([None, True, False, rng.randint(-100, 100), _rand_str(rng)])
    kind = rng.randint(0, 5)
    if kind == 0:
        return None
    if kind == 1:
        return rng.choice([True, False])
    if kind == 2:
        return rng.randint(-10000, 10000)
    if kind == 3:
        return _rand_str(rng)
    if kind == 4:
        return [_rand_json_val(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {
        _rand_str(rng, 8): _rand_json_val(rng, depth + 1)
        for _ in range(rng.randint(0, 4))
    }


def test_fuzz_canonical_json_and_key_shuffle() -> None:
    seed = _fuzz_seed()
    rng = random.Random(seed)
    for _ in range(300):
        obj = {
            f"k{i}_{_rand_str(rng, 4)}": _rand_json_val(rng)
            for i in range(rng.randint(0, 6))
        }
        try:
            b1 = canonical.canonical_json_bytes(obj)
        except (TypeError, ValueError):
            continue
        assert isinstance(b1, bytes), f"seed={seed}"
        keys = list(obj.keys())
        rng.shuffle(keys)
        shuffled = {k: obj[k] for k in keys}
        assert (
            canonical.canonical_json_bytes(shuffled) == b1
        ), f"seed={seed}: shuffle changed canonical bytes"


def test_fuzz_verify_and_mutations(tmp_path: Path) -> None:
    seed = _fuzz_seed()
    rng = random.Random(seed)
    key = signing.generate_private_key()
    pub = key.public_key()
    img = tmp_path / "fuzz.png"
    Image.new("RGB", (16, 16), color=(10, 20, 30)).save(img, format="PNG")
    valid_env = records.create_signed_record(img, key, "FuzzUser")
    file_hash = valid_env["record"]["file_sha256"]

    for _ in range(2000):
        garbage = _rand_json_val(rng)
        res = verify.verify_hash_against_envelope(file_hash, garbage, pub)
        assert (
            res.outcome != verify.OUTCOME_EXACT_MATCH
        ), f"seed={seed}: garbage matched"

    # Single-field mutation on valid envelope
    for _ in range(200):
        mut = copy.deepcopy(valid_env)
        rec = mut["record"]
        op = rng.choice(["change", "delete", "add"])
        if op == "change":
            k = rng.choice(list(rec.keys()))
            new_v = f"mut_{rng.randint(1, 999999)}"
            if rec[k] == new_v:
                continue
            rec[k] = new_v
        elif op == "delete":
            k = rng.choice(list(rec.keys()))
            del rec[k]
        else:
            rec[f"extra_{rng.randint(1, 9999)}"] = "x"
        res = verify.verify_hash_against_envelope(file_hash, mut, pub)
        assert (
            res.outcome != verify.OUTCOME_EXACT_MATCH
        ), f"seed={seed}: mutated envelope matched"

    # Random signature strings never raise
    msg = b"hello"
    for _ in range(300):
        sig = _rand_str(rng, 90)
        assert isinstance(signing.verify(pub, msg, sig), bool), f"seed={seed}"


def test_fuzz_chain_and_metadata_and_cli(tmp_path: Path) -> None:
    seed = _fuzz_seed()
    rng = random.Random(seed)
    key = signing.generate_private_key()
    pub = key.public_key()
    kid = signing.key_id_for_public_key(pub)

    p1 = tmp_path / "1.png"
    p2 = tmp_path / "2.png"
    p3 = tmp_path / "3.png"
    Image.new("RGB", (8, 8), color=(1, 1, 1)).save(p1, format="PNG")
    Image.new("RGB", (8, 8), color=(2, 2, 2)).save(p2, format="PNG")
    Image.new("RGB", (8, 8), color=(3, 3, 3)).save(p3, format="PNG")
    e1 = records.create_signed_record(p1, key, "A")
    e2 = records.create_signed_record(
        p2, key, "A", relationship="edit", parent_envelope=e1
    )
    e3 = records.create_signed_record(
        p3, key, "A", relationship="crop", parent_envelope=e2
    )
    valid_chain = [e1, e2, e3]

    for _ in range(100):
        rand_list = [_rand_json_val(rng) for _ in range(rng.randint(0, 4))]
        res = chain.verify_chain(
            rand_list, lambda k: pub if k == kid else None
        )
        assert isinstance(res.chain_valid, bool), f"seed={seed}"

    # Deletions, swaps, duplicates of valid chain never report valid
    for broken in ([e1, e3], [e2, e1, e3], [e1, e2, e2, e3], [e1, e1, e2]):
        res = chain.verify_chain(broken, lambda k: pub if k == kid else None)
        assert not res.chain_valid, f"seed={seed}: broken chain reported valid"

    # 200 bit-flipped or truncated PNG, JPEG, WebP files
    samples: list[bytes] = []
    for fmt in ("PNG", "JPEG", "WEBP"):
        buf = io.BytesIO()
        Image.new("RGB", (16, 16), color=(50, 60, 70)).save(buf, format=fmt)
        samples.append(buf.getvalue())

    for i in range(200):
        raw = bytearray(rng.choice(samples))
        if rng.random() < 0.5 and len(raw) > 4:
            raw = raw[: rng.randint(1, len(raw) - 1)]
        else:
            pos = rng.randrange(len(raw))
            raw[pos] ^= 1 << rng.randrange(8)
        f = tmp_path / f"m_{i}.img"
        f.write_bytes(bytes(raw))
        try:
            res = metadata.extract_image_metadata(f)
            assert isinstance(res, dict), f"seed={seed}"
        except metadata.UnsupportedImageError:
            pass

    # CLI verify on random record files returns 0..3 without traceback
    pub_path = tmp_path / "k.pub.pem"
    pub_path.write_bytes(signing.public_key_to_pem(pub))
    for i in range(20):
        rec_f = tmp_path / f"rand_{i}.json"
        rec_f.write_bytes(
            os.urandom(rng.randint(0, 64))
            if i % 2 == 0
            else sha256_bytes(b"x").encode("ascii")
        )
        rc = cli.main(["verify", str(p1), str(rec_f), "--public-key", str(pub_path)])
        assert rc in (0, 1, 2, 3), f"seed={seed}"
