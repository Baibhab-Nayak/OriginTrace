"""Deterministic provenance history zip bundle exporter."""

import io
import json
import zipfile
from typing import Any

from sqlalchemy.orm import Session

from origintrace import versions
from origintrace.api.verification import LIMITATIONS
from origintrace.core.hashing import sha256_bytes
from origintrace.db import repository
from origintrace.versions import ChainError

_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
_FILE_MODE = (0o100644 & 0xFFFF) << 16


def _build_verify_txt(
    record_files: list[str], key_files: list[str]
) -> bytes:
    rec_args = " ".join(record_files)
    key_args_ind = " ".join(f"--key {kf}" for kf in key_files)
    key_args_cli = " ".join(f"--public-key {kf}" for kf in key_files)
    lines = [
        "OriginTrace History Bundle",
        "==========================",
        "",
        "This archive contains signed provenance records (ordered oldest first)",
        "and the Ed25519 public keys needed to verify them offline.",
        "No image files or private keys are included.",
        "",
        "Contents:",
        "  - VERIFY.txt          These instructions",
        "  - MANIFEST.json       SHA-256 and byte sizes of bundled files",
        "  - records/*.json      Signed provenance envelopes (oldest first)",
        "  - keys/*.pub.pem      Ed25519 public keys (including retired keys)",
        "",
        "Verify with OriginTrace CLI:",
        f"  python -m origintrace chain {rec_args} {key_args_cli}",
        "",
        "Verify independently (no OriginTrace code imported):",
        f"  python docs/examples/verify_chain_independent.py {key_args_ind} {rec_args}",
        "",
        "Limitations:",
        *(f"  - {lim}" for lim in LIMITATIONS),
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def build_chain_bundle(session: Session, record_id: str) -> bytes:
    """Build a deterministic zip archive for record_id's provenance chain."""
    chain_envs = versions.get_chain(session, record_id)
    chain_res = versions.verify_record_chain(session, record_id)
    if not chain_res.chain_valid:
        raise ChainError("Provenance chain failed verification.")

    entries: dict[str, bytes] = {}
    record_files: list[str] = []
    key_ids: set[str] = set()

    for idx, env in enumerate(chain_envs, start=1):
        rec = env["record"]
        rid = rec["record_id"]
        rel_name = f"records/{idx:02d}-{rid}.origintrace.json"
        record_files.append(rel_name)
        entries[rel_name] = (
            json.dumps(env, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        ).encode("utf-8")
        key_ids.add(env["public_key_id"])

    key_files: list[str] = []
    for kid in sorted(key_ids):
        key_row = repository.get_signing_key(session, kid)
        if key_row is None:
            raise ChainError(f"Signing key {kid} not found.")
        k_name = f"keys/{kid}.pub.pem"
        key_files.append(k_name)
        entries[k_name] = key_row["public_key_pem"].encode("utf-8")

    entries["VERIFY.txt"] = _build_verify_txt(record_files, key_files)

    manifest_files: dict[str, Any] = {}
    for name in sorted(entries):
        data = entries[name]
        manifest_files[name] = {
            "size": len(data),
            "sha256": sha256_bytes(data),
        }
    entries["MANIFEST.json"] = (
        json.dumps({"files": manifest_files}, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=_FIXED_ZIP_TIME)
            info.external_attr = _FILE_MODE
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, entries[name])
    return buf.getvalue()
