"""Standalone OriginTrace chain verifier using only stdlib and cryptography."""

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_CHAIN_DEPTH = 100
MAX_RECORD_BYTES = 1024 * 1024
RELATIONSHIPS = ("edit", "crop", "resize", "composite", "ai_edit", "other")
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _sha256_file_chunks(path: Path) -> str:
    # Hash the image in 1 MiB chunks so large files stay out of memory.
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_bytes(record: dict) -> bytes:
    # Match OriginTrace canonical JSON rules: sorted keys, tight separators, raw UTF-8.
    return json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _is_hex64(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def _structure_ok(envelope: object) -> bool:
    # Envelope must have exact 4 keys and required typed fields inside record.
    expected = {"record", "record_hash", "signature", "public_key_id"}
    if not isinstance(envelope, dict) or set(envelope.keys()) != expected:
        return False
    rec = envelope["record"]
    if not isinstance(rec, dict) or not all(
        isinstance(envelope[k], str)
        for k in ("record_hash", "signature", "public_key_id")
    ):
        return False
    if type(rec.get("schema_version")) is not int or rec["schema_version"] != 1:
        return False
    if not (isinstance(rec.get("record_id"), str) and _is_hex64(rec.get("file_sha256"))):
        return False
    if not (
        isinstance(rec.get("registered_by"), str)
        and isinstance(rec.get("registered_at"), str)
        and isinstance(rec.get("relationship"), str)
    ):
        return False
    pid, phash = rec.get("parent_record_id"), rec.get("parent_record_hash")
    return (pid is None or isinstance(pid, str)) and (
        phash is None or isinstance(phash, str)
    )


def _load_keys(key_paths: list[str]) -> dict[str, Ed25519PublicKey]:
    # Key ID is the first 16 hex chars of SHA-256 of the raw Ed25519 public bytes.
    keys: dict[str, Ed25519PublicKey] = {}
    for raw_path in key_paths:
        pub = serialization.load_pem_public_key(Path(raw_path).read_bytes())
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("Public key is not an Ed25519 key.")
        raw_pub = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        keys[hashlib.sha256(raw_pub).hexdigest()[:16]] = pub
    return keys


def _load_records(paths: list[str]) -> list[dict]:
    # Enforce the 1 MiB record limit and require each file to be a JSON object.
    envelopes: list[dict] = []
    for raw_path in paths:
        path = Path(raw_path)
        if path.stat().st_size > MAX_RECORD_BYTES:
            raise ValueError("Record file exceeds 1 MiB limit.")
        raw = path.read_bytes()
        if len(raw) > MAX_RECORD_BYTES:
            raise ValueError("Record file exceeds 1 MiB limit.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Record file must contain a JSON object.")
        envelopes.append(data)
    return envelopes


def _verify_chain(
    envelopes: list[dict], keys: dict[str, Ed25519PublicKey]
) -> tuple[bool, list[tuple[bool, bool, bool]], str | None]:
    # Reject empty chains or chains deeper than MAX_CHAIN_DEPTH.
    if not envelopes or len(envelopes) > MAX_CHAIN_DEPTH:
        return False, [], None

    results: list[tuple[bool, bool, bool]] = []
    seen_ids: set[str] = set()
    prev_ok, prev_id, prev_hash, prev_ts = False, None, None, None
    all_ok = True
    last_sha256: str | None = None

    for idx, env in enumerate(envelopes):
        ok_struct = _structure_ok(env)
        rec = env["record"] if ok_struct else {}
        rh_ok = False
        sig_ok = False
        link_ok = False
        recomputed: str | None = None

        if ok_struct:
            try:
                canon = _canonical_bytes(rec)
                recomputed = hashlib.sha256(canon).hexdigest()
                rh_ok = env["record_hash"] == recomputed
                pub = keys.get(env["public_key_id"])
                if pub is not None:
                    sig = base64.b64decode(
                        env["signature"].encode("ascii"), validate=True
                    )
                    if len(sig) == 64:
                        pub.verify(sig, canon)
                        sig_ok = True
            except Exception:
                rh_ok = False
                sig_ok = False

            ts = rec["registered_at"]
            ts_valid = bool(_TS_RE.fullmatch(ts))
            if idx == 0:
                link_ok = (
                    rec["relationship"] == "original"
                    and rec["parent_record_id"] is None
                    and rec["parent_record_hash"] is None
                    and ts_valid
                )
            elif prev_ok and prev_id is not None and prev_hash is not None:
                # Derived records must point to the exact previous ID and recomputed hash.
                link_ok = (
                    rec["relationship"] in RELATIONSHIPS
                    and rec["parent_record_id"] == prev_id
                    and rec["parent_record_hash"] == prev_hash
                    and rec["record_id"] not in seen_ids
                    and ts_valid
                    and prev_ts is not None
                    and ts >= prev_ts
                )
            seen_ids.add(rec["record_id"])
            prev_ok, prev_id, prev_hash, prev_ts = (
                True,
                rec["record_id"],
                recomputed,
                ts if ts_valid else None,
            )
            last_sha256 = rec["file_sha256"]
        else:
            prev_ok, prev_id, prev_hash, prev_ts = False, None, None, None
            last_sha256 = None

        if not (ok_struct and rh_ok and sig_ok and link_ok):
            all_ok = False
        results.append((rh_ok, sig_ok, link_ok))

    return all_ok, results, last_sha256 if all_ok else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independently verify an OriginTrace version chain."
    )
    parser.add_argument(
        "--key", action="append", required=True, help="Ed25519 public key PEM path."
    )
    parser.add_argument(
        "--image", help="Optional image file to match against the newest record."
    )
    parser.add_argument("records", nargs="+", help="Record files ordered oldest first.")
    args = parser.parse_args(argv)

    try:
        keys = _load_keys(args.key)
        envelopes = _load_records(args.records)
        image_hash = _sha256_file_chunks(Path(args.image)) if args.image else None
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3

    valid, links, newest_hash = _verify_chain(envelopes, keys)
    print(f"CHAIN: {'valid' if valid else 'invalid'}")
    for pos, (rh_ok, sig_ok, link_ok) in enumerate(links, start=1):
        print(
            f"link {pos}: record_hash {'ok' if rh_ok else 'FAILED'}, "
            f"signature {'ok' if sig_ok else 'FAILED'}, "
            f"link {'ok' if link_ok else 'FAILED'}"
        )
    if image_hash is not None:
        matched = valid and newest_hash == image_hash
        print(
            "image: matches newest record"
            if matched
            else "image: does NOT match newest record"
        )
        if valid and not matched:
            return 1
    return 0 if valid else 2


if __name__ == "__main__":
    raise SystemExit(main())
