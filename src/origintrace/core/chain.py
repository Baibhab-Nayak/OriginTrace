"""Pure verification logic for provenance version chains."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from origintrace.core.canonical import canonical_json_bytes
from origintrace.core.records import (
    RELATIONSHIPS,
    SCHEMA_VERSION,
    compute_record_hash,
)
from origintrace.core.signing import key_id_for_public_key, verify

MAX_CHAIN_DEPTH = 100

KeyResolver = Callable[[str], Ed25519PublicKey | None]

_HEX_CHARS = frozenset("0123456789abcdef")
_ENVELOPE_KEYS = frozenset(
    {"record", "record_hash", "signature", "public_key_id"}
)
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LIMITATION_MESSAGE = (
    "Version relationships are declared by whoever registered them. "
    "OriginTrace does not detect edits that were never registered."
)


@dataclass(frozen=True)
class ChainResult:
    """Structured outcome of verifying a provenance version chain."""

    chain_valid: bool
    length: int
    root_record_id: str | None
    head_record_id: str | None
    links: list[dict[str, Any]]
    messages: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dict representation with 6 keys."""
        return {
            "chain_valid": self.chain_valid,
            "length": self.length,
            "root_record_id": self.root_record_id,
            "head_record_id": self.head_record_id,
            "links": [dict(link) for link in self.links],
            "messages": list(self.messages),
        }


def _is_lowercase_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value)
    )


def _extract_record_id(envelope: Any) -> str | None:
    if isinstance(envelope, dict):
        record = envelope.get("record")
        if isinstance(record, dict):
            record_id = record.get("record_id")
            if isinstance(record_id, str):
                return record_id
    return None


def _is_valid_structure(envelope: Any) -> bool:
    if (
        not isinstance(envelope, dict)
        or frozenset(envelope.keys()) != _ENVELOPE_KEYS
    ):
        return False
    record = envelope["record"]
    if not isinstance(record, dict):
        return False
    if not all(
        isinstance(envelope[k], str)
        for k in ("record_hash", "signature", "public_key_id")
    ):
        return False
    schema_version = record.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        return False
    if not isinstance(record.get("record_id"), str):
        return False
    if not _is_lowercase_sha256(record.get("file_sha256")):
        return False
    if not all(
        isinstance(record.get(k), str)
        for k in ("registered_by", "registered_at", "relationship")
    ):
        return False
    if "parent_record_id" not in record or "parent_record_hash" not in record:
        return False
    parent_id = record["parent_record_id"]
    parent_hash = record["parent_record_hash"]
    if parent_id is not None and not isinstance(parent_id, str):
        return False
    if parent_hash is not None and not isinstance(parent_hash, str):
        return False
    return True


def verify_chain(envelopes: Any, resolve_key: KeyResolver) -> ChainResult:
    """Verify an oldest-first sequence of provenance envelopes."""
    if not isinstance(envelopes, (list, tuple)):
        return ChainResult(
            chain_valid=False,
            length=0,
            root_record_id=None,
            head_record_id=None,
            links=[],
            messages=[
                "The recorded version history cannot be trusted: "
                "input must be a list or tuple of envelopes.",
                _LIMITATION_MESSAGE,
            ],
        )

    total = len(envelopes)
    if total == 0 or total > MAX_CHAIN_DEPTH:
        reason = (
            "version history is empty"
            if total == 0
            else f"version history exceeds maximum depth of {MAX_CHAIN_DEPTH}"
        )
        return ChainResult(
            chain_valid=False,
            length=total,
            root_record_id=None,
            head_record_id=None,
            links=[],
            messages=[
                f"The recorded version history cannot be trusted: {reason}.",
                _LIMITATION_MESSAGE,
            ],
        )

    links: list[dict[str, Any]] = []
    failure_messages: list[str] = []
    seen_record_ids: set[str] = set()
    prev_record: dict[str, Any] | None = None
    prev_computed_hash: str | None = None

    for pos, envelope in enumerate(envelopes, start=1):
        structure_ok = _is_valid_structure(envelope)
        readable_id = _extract_record_id(envelope)

        computed_hash: str | None = None
        record_hash_valid = False
        signature_valid = False
        chain_link_valid = False

        if structure_ok:
            record: dict[str, Any] = envelope["record"]
            try:
                computed_hash = compute_record_hash(record)
                record_hash_valid = envelope["record_hash"] == computed_hash
            except (TypeError, ValueError):
                computed_hash = None
                record_hash_valid = False

            public_key = resolve_key(envelope["public_key_id"])
            if (
                public_key is not None
                and isinstance(public_key, Ed25519PublicKey)
                and key_id_for_public_key(public_key)
                == envelope["public_key_id"]
            ):
                try:
                    canonical_bytes = canonical_json_bytes(record)
                    signature_valid = (
                        verify(
                            public_key,
                            canonical_bytes,
                            envelope["signature"],
                        )
                        is True
                    )
                except (TypeError, ValueError):
                    signature_valid = False

            if pos == 1:
                chain_link_valid = (
                    record["relationship"] == "original"
                    and record["parent_record_id"] is None
                    and record["parent_record_hash"] is None
                )
            elif prev_record is not None and prev_computed_hash is not None:
                rel_ok = (
                    record["relationship"] in RELATIONSHIPS
                    and record["relationship"] != "original"
                )
                id_ok = (
                    record["parent_record_id"] == prev_record["record_id"]
                )
                hash_ok = record["parent_record_hash"] == prev_computed_hash
                unique_ok = record["record_id"] not in seen_record_ids
                cur_ts = record["registered_at"]
                prev_ts = prev_record["registered_at"]
                ts_ok = (
                    bool(_TIMESTAMP_RE.match(cur_ts))
                    and bool(_TIMESTAMP_RE.match(prev_ts))
                    and cur_ts >= prev_ts
                )
                chain_link_valid = (
                    rel_ok and id_ok and hash_ok and unique_ok and ts_ok
                )

            seen_record_ids.add(record["record_id"])
            prev_record = record
            prev_computed_hash = computed_hash
        else:
            prev_record = None
            prev_computed_hash = None

        trusted = (
            structure_ok
            and record_hash_valid
            and signature_valid
            and chain_link_valid
        )

        if not trusted:
            if not structure_ok:
                failure_messages.append(f"Version {pos}: record is malformed.")
            else:
                reasons: list[str] = []
                if not record_hash_valid:
                    reasons.append(
                        "the record hash does not match its contents"
                    )
                if not signature_valid:
                    reasons.append(
                        "the signature is not valid or its signing key is unknown"
                    )
                if not chain_link_valid:
                    if pos == 1:
                        reasons.append("is not a valid original record")
                    else:
                        reasons.append(
                            "the link to the previous version is broken"
                        )
                failure_messages.append(
                    f"Version {pos}: {'; '.join(reasons)}."
                )

        links.append(
            {
                "position": pos,
                "record_id": readable_id,
                "relationship": (
                    envelope["record"]["relationship"] if trusted else None
                ),
                "registered_at": (
                    envelope["record"]["registered_at"] if trusted else None
                ),
                "registered_by": (
                    envelope["record"]["registered_by"] if trusted else None
                ),
                "file_sha256": (
                    envelope["record"]["file_sha256"] if trusted else None
                ),
                "record_hash_valid": record_hash_valid,
                "signature_valid": signature_valid,
                "chain_link_valid": chain_link_valid,
                "trusted": trusted,
            }
        )

    chain_valid = all(link["trusted"] for link in links)
    if chain_valid:
        messages = [
            "The recorded version history is intact: every record is correctly "
            "signed and each version points to the exact record before it.",
            _LIMITATION_MESSAGE,
        ]
    else:
        messages = [
            "The recorded version history cannot be trusted.",
            *failure_messages,
            _LIMITATION_MESSAGE,
        ]

    return ChainResult(
        chain_valid=chain_valid,
        length=total,
        root_record_id=links[0]["record_id"],
        head_record_id=links[-1]["record_id"],
        links=links,
        messages=messages,
    )
