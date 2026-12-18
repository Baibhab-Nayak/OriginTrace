"""Tests for docs/examples/verify_chain_independent.py."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PIL import Image

from origintrace.core.chain import verify_chain
from origintrace.core.records import create_signed_record
from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    public_key_to_pem,
)

SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "examples"
    / "verify_chain_independent.py"
)


def _run_indep(
    keys: list[Path], records: list[Path], image: Path | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPT)]
    for key in keys:
        cmd.extend(["--key", str(key)])
    if image is not None:
        cmd.extend(["--image", str(image)])
    cmd.extend(str(r) for r in records)
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _make_png(path: Path, color: tuple[int, int, int]) -> Path:
    Image.new("RGB", (12, 12), color=color).save(path, format="PNG")
    return path


def _write_env(path: Path, env: dict) -> Path:
    path.write_text(json.dumps(env), encoding="utf-8")
    return path


def test_independent_script_source_constraints() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "import origintrace" not in text
    assert "from origintrace" not in text
    assert len(text.splitlines()) < 220


def test_independent_matrix_agrees_with_verify_chain(tmp_path: Path) -> None:
    k1 = generate_private_key()
    k2 = generate_private_key()
    wrong = generate_private_key()

    pub1 = tmp_path / "k1.pub.pem"
    pub1.write_bytes(public_key_to_pem(k1.public_key()))
    pub2 = tmp_path / "k2.pub.pem"
    pub2.write_bytes(public_key_to_pem(k2.public_key()))
    pub_wrong = tmp_path / "wrong.pub.pem"
    pub_wrong.write_bytes(public_key_to_pem(wrong.public_key()))

    key_map = {
        key_id_for_public_key(k1.public_key()): k1.public_key(),
        key_id_for_public_key(k2.public_key()): k2.public_key(),
    }

    t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    img1 = _make_png(tmp_path / "1.png", (1, 1, 1))
    img2 = _make_png(tmp_path / "2.png", (2, 2, 2))
    img3 = _make_png(tmp_path / "3.png", (3, 3, 3))

    e1 = create_signed_record(img1, k1, "Alice", now=t0)
    e2 = create_signed_record(
        img2,
        k2,
        "Alice",
        relationship="edit",
        parent_envelope=e1,
        now=t0 + timedelta(minutes=1),
    )
    e3 = create_signed_record(
        img3,
        k1,
        "Alice",
        relationship="crop",
        parent_envelope=e2,
        now=t0 + timedelta(minutes=2),
    )

    p1 = _write_env(tmp_path / "e1.json", e1)
    p2 = _write_env(tmp_path / "e2.json", e2)
    p3 = _write_env(tmp_path / "e3.json", e3)

    # Backwards timestamp
    e_back = create_signed_record(
        img2,
        k1,
        "Alice",
        relationship="edit",
        parent_envelope=e1,
        now=t0 - timedelta(minutes=1),
    )
    p_back = _write_env(tmp_path / "e_back.json", e_back)

    # Tampered parent
    e1_tampered = json.loads(json.dumps(e1))
    e1_tampered["record"]["registered_by"] = "Mallory"
    p1_tampered = _write_env(tmp_path / "e1_tampered.json", e1_tampered)

    # Attacker re-signed
    e1_forged = create_signed_record(img1, wrong, "Attacker", now=t0)
    p1_forged = _write_env(tmp_path / "e1_forged.json", e1_forged)

    cases = [
        ([pub1, pub2], [p1, p2, p3], [e1, e2, e3]),
        ([pub1, pub2], [p1, p3], [e1, e3]),
        ([pub1, pub2], [p3, p2, p1], [e3, e2, e1]),
        ([pub1, pub2], [p1, p2, p2], [e1, e2, e2]),
        ([pub1, pub2], [p1_tampered, p2], [e1_tampered, e2]),
        ([pub1, pub2, pub_wrong], [p1_forged, p2], [e1_forged, e2]),
        ([pub_wrong], [p1, p2], [e1, e2]),
        ([pub1, pub2], [p1, p_back], [e1, e_back]),
    ]
    for keys_used, paths_used, envs_used in cases:
        proc = _run_indep(keys_used, paths_used)
        if keys_used == [pub_wrong]:
            expected = verify_chain(
                envs_used,
                lambda kid: (
                    wrong.public_key()
                    if kid == key_id_for_public_key(wrong.public_key())
                    else None
                ),
            )
        else:
            expected = verify_chain(envs_used, lambda kid: key_map.get(kid))
        expected_rc = 0 if expected.chain_valid else 2
        assert proc.returncode == expected_rc

    # --image exit 0 and exit 1
    assert _run_indep([pub1, pub2], [p1, p2, p3], image=img3).returncode == 0
    assert _run_indep([pub1, pub2], [p1, p2, p3], image=img1).returncode == 1

    # Malformed file -> exit 3
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    proc_bad = _run_indep([pub1], [bad])
    assert proc_bad.returncode == 3
    assert "Traceback" not in proc_bad.stderr


def test_independent_depth_100_and_101(tmp_path: Path) -> None:
    key = generate_private_key()
    pub = tmp_path / "k.pub.pem"
    pub.write_bytes(public_key_to_pem(key.public_key()))
    img = _make_png(tmp_path / "img.png", (7, 8, 9))
    base_t = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)

    paths: list[Path] = []
    envs: list[dict] = []
    prev = None
    for i in range(101):
        rel = "original" if i == 0 else "edit"
        env = create_signed_record(
            img,
            key,
            "Alice",
            relationship=rel,
            parent_envelope=prev,
            now=base_t + timedelta(seconds=i),
        )
        prev = env
        envs.append(env)
        p = _write_env(tmp_path / f"r{i}.json", env)
        paths.append(p)

    assert _run_indep([pub], paths[:100]).returncode == 0
    assert _run_indep([pub], paths[:101]).returncode == 2
