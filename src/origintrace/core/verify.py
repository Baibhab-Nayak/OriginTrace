"""Verification of files and hashes against signed provenance envelopes."""

import os
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from origintrace.core.canonical import canonical_json_bytes
from origintrace.core.hashing import sha256_file
from origintrace.core.records import SCHEMA_VERSION, compute_record_hash
from origintrace.core.signing import key_id_for_public_key, verify

OUTCOME_EXACT_MATCH = "exact_match"
OUTCOME_NO_MATCH = "no_match"
OUTCOME_INSUFFICIENT = "insufficient_provenance"

_ENVELOPE_KEYS = frozenset(
    {"record", "record_hash", "signature", "public_key_id"}
)
_HEX_CHARS = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class VerificationResult:
    """Structured outcome of verifying a file or hash against an envelope."""

    outcome: str
    file_hash_matches: bool
    signature_valid: bool
    record_hash_valid: bool
    chain_valid: bool | None
    record_id: str | None
    messages: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict representation with 7 keys."""
        return {
            "outcome": self.outcome,
            "file_hash_matches": self.file_hash_matches,
            "signature_valid": self.signature_valid,
            "record_hash_valid": self.record_hash_valid,
            "chain_valid": self.chain_valid,
            "record_id": self.record_id,
            "messages": list(self.messages),
        }


def _normalize_sha256(file_sha256: str) -> str:
    if not isinstance(file_sha256, str):
        raise ValueError("file_sha256 must be a 64-character hex string")
    normalized = file_sha256.lower()
    if len(normalized) != 64 or any(ch not in _HEX_CHARS for ch in normalized):
        raise ValueError("file_sha256 must be a 64-character hex string")
    return normalized


def _is_valid_lowercase_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value)
    )


def _extract_readable_record_id(envelope: Any) -> str | None:
    if isinstance(envelope, dict):
        record = envelope.get("record")
        if isinstance(record, dict):
            record_id = record.get("record_id")
            if isinstance(record_id, str):
                return record_id
    return None


def _is_valid_envelope_structure(envelope: Any) -> bool:
    if not isinstance(envelope, dict):
        return False
    if frozenset(envelope.keys()) != _ENVELOPE_KEYS:
        return False
    if not isinstance(envelope["record"], dict):
        return False
    if not isinstance(envelope["record_hash"], str):
        return False
    if not isinstance(envelope["signature"], str):
        return False
    if not isinstance(envelope["public_key_id"], str):
        return False

    record = envelope["record"]
    schema_version = record.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        return False
    if not isinstance(record.get("record_id"), str):
        return False
    if not _is_valid_lowercase_sha256(record.get("file_sha256")):
        return False
    return True


def verify_hash_against_envelope(
    file_sha256: str, envelope: Any, public_key: Ed25519PublicKey
) -> VerificationResult:
    """Verify a SHA-256 hex digest against a signed provenance envelope."""
    normalized_hash = _normalize_sha256(file_sha256)

    if not _is_valid_envelope_structure(envelope):
        return VerificationResult(
            outcome=OUTCOME_INSUFFICIENT,
            file_hash_matches=False,
            signature_valid=False,
            record_hash_valid=False,
            chain_valid=None,
            record_id=_extract_readable_record_id(envelope),
            messages=[
                "There is not enough trustworthy evidence: "
                "the provenance record is malformed or unsupported."
            ],
        )

    record: dict[str, Any] = envelope["record"]
    record_id: str = record["record_id"]

    try:
        canonical_bytes = canonical_json_bytes(record)
        computed_hash = compute_record_hash(record)
    except (TypeError, ValueError):
        return VerificationResult(
            outcome=OUTCOME_INSUFFICIENT,
            file_hash_matches=False,
            signature_valid=False,
            record_hash_valid=False,
            chain_valid=None,
            record_id=record_id,
            messages=[
                "There is not enough trustworthy evidence: "
                "the provenance record is malformed or unsupported."
            ],
        )

    record_hash_valid = envelope["record_hash"] == computed_hash
    key_matches = envelope["public_key_id"] == key_id_for_public_key(public_key)
    sig_ok = verify(public_key, canonical_bytes, envelope["signature"]) is True
    signature_valid = key_matches and sig_ok
    file_hash_matches = normalized_hash == record["file_sha256"]

    if record_hash_valid and signature_valid and file_hash_matches:
        return VerificationResult(
            outcome=OUTCOME_EXACT_MATCH,
            file_hash_matches=True,
            signature_valid=True,
            record_hash_valid=True,
            chain_valid=None,
            record_id=record_id,
            messages=[
                "The file is identical to the registered file. "
                "This does not confirm that its content is truthful or authentic."
            ],
        )

    if record_hash_valid and signature_valid:
        return VerificationResult(
            outcome=OUTCOME_NO_MATCH,
            file_hash_matches=False,
            signature_valid=True,
            record_hash_valid=True,
            chain_valid=None,
            record_id=record_id,
            messages=[
                "The file does not match this provenance record. "
                "This does not mean the file is fake; "
                "it may simply not be the registered file."
            ],
        )

    failed: list[str] = []
    if not record_hash_valid:
        failed.append("record hash")
    if not key_matches:
        failed.append("key mismatch")
    if not sig_ok:
        failed.append("signature")

    return VerificationResult(
        outcome=OUTCOME_INSUFFICIENT,
        file_hash_matches=file_hash_matches,
        signature_valid=signature_valid,
        record_hash_valid=record_hash_valid,
        chain_valid=None,
        record_id=record_id,
        messages=[
            "There is not enough trustworthy evidence to verify this file. "
            f"Failed checks: {', '.join(failed)}."
        ],
    )


def verify_file_against_envelope(
    file_path: str | os.PathLike[str],
    envelope: Any,
    public_key: Ed25519PublicKey,
) -> VerificationResult:
    """Hash file_path with SHA-256 and verify it against a provenance envelope."""
    file_sha256 = sha256_file(file_path)
    return verify_hash_against_envelope(file_sha256, envelope, public_key)
