"""Standalone OriginTrace record verifier using only stdlib and cryptography."""

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _sha256_file_chunks(path: Path) -> str:
    # Read in 1 MiB chunks so large images are never loaded into memory at once.
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _is_valid_structure(envelope: object) -> bool:
    # Envelope must have exactly the 4 expected top-level keys.
    expected_keys = {"record", "record_hash", "signature", "public_key_id"}
    if not isinstance(envelope, dict) or set(envelope.keys()) != expected_keys:
        return False
    record = envelope["record"]
    if not isinstance(record, dict) or not all(
        isinstance(envelope[k], str)
        for k in ("record_hash", "signature", "public_key_id")
    ):
        return False
    # Record must declare schema_version 1, string record_id, and 64-char hex sha256.
    if type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        return False
    file_hash = record.get("file_sha256")
    return (
        isinstance(record.get("record_id"), str)
        and isinstance(file_hash, str)
        and len(file_hash) == 64
        and all(ch in "0123456789abcdef" for ch in file_hash)
    )


def _verify(image_path: Path, record_path: Path, pubkey_path: Path) -> int:
    # Load inputs; unreadable files or invalid JSON/PEM return exit code 3.
    envelope = json.loads(record_path.read_text(encoding="utf-8"))
    pub_key = serialization.load_pem_public_key(pubkey_path.read_bytes())
    if not isinstance(pub_key, Ed25519PublicKey):
        raise ValueError("Public key is not an Ed25519 key.")
    actual_file_hash = _sha256_file_chunks(image_path)

    if not _is_valid_structure(envelope):
        print("RESULT: insufficient_provenance")
        for name in ("record_hash", "key_id", "signature", "file_hash"):
            print(f"{name}: FAILED")
        return 2

    # Build canonical JSON bytes matching the OriginTrace specification.
    record = envelope["record"]
    canonical_bytes = json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    expected_hash = hashlib.sha256(canonical_bytes).hexdigest()
    record_hash_ok = envelope["record_hash"] == expected_hash
    # Key ID is the first 16 lowercase hex chars of SHA-256 of raw public key bytes.
    raw_pub = pub_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    key_id_ok = envelope["public_key_id"] == hashlib.sha256(raw_pub).hexdigest()[:16]
    # Verify the base64-encoded Ed25519 signature over canonical record bytes.
    sig_ok = False
    try:
        sig_bytes = base64.b64decode(
            envelope["signature"].encode("ascii"), validate=True
        )
        if len(sig_bytes) == 64:
            pub_key.verify(sig_bytes, canonical_bytes)
            sig_ok = True
    except Exception:
        sig_ok = False
    file_hash_ok = actual_file_hash == record["file_sha256"]

    if record_hash_ok and key_id_ok and sig_ok and file_hash_ok:
        outcome, code = "exact_match", 0
    elif record_hash_ok and key_id_ok and sig_ok:
        outcome, code = "no_match", 1
    else:
        outcome, code = "insufficient_provenance", 2

    print(f"RESULT: {outcome}")
    print(f"record_hash: {'ok' if record_hash_ok else 'FAILED'}")
    print(f"key_id: {'ok' if key_id_ok else 'FAILED'}")
    print(f"signature: {'ok' if sig_ok else 'FAILED'}")
    print(f"file_hash: {'ok' if file_hash_ok else 'FAILED'}")
    return code


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify an OriginTrace record.")
    parser.add_argument("image", type=Path, help="Path to the image file.")
    parser.add_argument("record", type=Path, help="Path to the provenance JSON.")
    parser.add_argument("public_key", type=Path, help="Path to Ed25519 public PEM.")
    args = parser.parse_args()
    try:
        return _verify(args.image, args.record, args.public_key)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
