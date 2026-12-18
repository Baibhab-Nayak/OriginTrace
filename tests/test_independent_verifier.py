"""Tests comparing the standalone independent verifier against origintrace.core.verify."""

import copy
import json
import subprocess
import sys
from pathlib import Path

from PIL import Image

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key, public_key_to_pem
from origintrace.core.verify import verify_file_against_envelope

SCRIPT_PATH = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "examples"
    / "verify_independent.py"
)


def _make_png(path: Path) -> Path:
    Image.new("RGB", (20, 20), color=(40, 80, 120)).save(path, format="PNG")
    return path


def _run_independent(
    image_path: Path, record_path: Path, pubkey_path: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            str(image_path),
            str(record_path),
            str(pubkey_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def test_independent_verifier_has_no_origintrace_imports() -> None:
    """Verify the standalone script never imports origintrace."""
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    assert "import origintrace" not in source
    assert "from origintrace" not in source


def test_independent_verifier_matches_core_verify(tmp_path: Path) -> None:
    """Verify standalone script agrees with origintrace.core.verify in all cases."""
    key = generate_private_key()
    other_key = generate_private_key()

    pub_path = tmp_path / "pub.pem"
    pub_path.write_bytes(public_key_to_pem(key.public_key()))
    other_pub_path = tmp_path / "other_pub.pem"
    other_pub_path.write_bytes(public_key_to_pem(other_key.public_key()))

    img = _make_png(tmp_path / "photo.png")
    envelope = create_signed_record(img, key, "alice")
    rec_path = tmp_path / "record.json"
    rec_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")

    # 1. Untouched file -> exact_match (exit 0)
    proc_ok = _run_independent(img, rec_path, pub_path)
    core_ok = verify_file_against_envelope(img, envelope, key.public_key())
    assert proc_ok.returncode == 0
    assert proc_ok.stdout.splitlines()[0] == f"RESULT: {core_ok.outcome}"

    # 2. One byte appended to a copy -> no_match (exit 1)
    modified = tmp_path / "modified.png"
    modified.write_bytes(img.read_bytes() + b"\x00")
    proc_mod = _run_independent(modified, rec_path, pub_path)
    core_mod = verify_file_against_envelope(modified, envelope, key.public_key())
    assert proc_mod.returncode == 1
    assert proc_mod.stdout.splitlines()[0] == f"RESULT: {core_mod.outcome}"

    # 3. Tampered record -> insufficient_provenance (exit 2)
    tampered = copy.deepcopy(envelope)
    tampered["record"]["registered_by"] = "mallory"
    tamp_path = tmp_path / "tampered.json"
    tamp_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    proc_tamp = _run_independent(img, tamp_path, pub_path)
    core_tamp = verify_file_against_envelope(img, tampered, key.public_key())
    assert proc_tamp.returncode == 2
    assert proc_tamp.stdout.splitlines()[0] == f"RESULT: {core_tamp.outcome}"

    # 4. Wrong public key -> insufficient_provenance (exit 2)
    proc_wrong = _run_independent(img, rec_path, other_pub_path)
    core_wrong = verify_file_against_envelope(
        img, envelope, other_key.public_key()
    )
    assert proc_wrong.returncode == 2
    assert proc_wrong.stdout.splitlines()[0] == f"RESULT: {core_wrong.outcome}"

    # 5. Malformed envelope (missing key) -> insufficient_provenance (exit 2)
    malformed = copy.deepcopy(envelope)
    del malformed["signature"]
    mal_path = tmp_path / "malformed.json"
    mal_path.write_text(json.dumps(malformed, indent=2), encoding="utf-8")
    proc_mal = _run_independent(img, mal_path, pub_path)
    core_mal = verify_file_against_envelope(img, malformed, key.public_key())
    assert proc_mal.returncode == 2
    assert proc_mal.stdout.splitlines()[0] == f"RESULT: {core_mal.outcome}"

    # 6. Missing image -> exit 3
    proc_missing = _run_independent(tmp_path / "missing.png", rec_path, pub_path)
    assert proc_missing.returncode == 3
    assert "Traceback" not in proc_missing.stderr
