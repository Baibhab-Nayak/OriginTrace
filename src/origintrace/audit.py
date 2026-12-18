"""Read-only database integrity and provenance audit for OriginTrace."""

import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from origintrace import keymanager, versions
from origintrace.core import canonical, records, signing
from origintrace.db.models import ProvenanceRecord, SigningKey
from origintrace.keymanager import KeyIntegrityError, UnknownKeyError

_BATCH_SIZE = 500
_HEX64 = frozenset("0123456789abcdef")

_DETAILS: dict[str, str] = {
    "record_json_unreadable": "Stored record JSON is unreadable or not a JSON object.",
    "envelope_structure": "Stored record does not match the required envelope structure.",
    "record_hash_mismatch": "Stored record hash does not match the canonical record.",
    "column_mismatch": "Database columns do not match the signed record fields.",
    "key_unknown": "Signing key referenced by this record is not in signing_keys.",
    "key_integrity": "Stored public key PEM does not load or match its key_id.",
    "signature_invalid": "Ed25519 signature verification failed for this record.",
    "parent_missing": "Referenced parent record does not exist in the database.",
    "parent_link_broken": "Stored parent_record_hash does not match the parent record.",
    "chain_invalid": "Version chain ending at this head record failed verification.",
}


@dataclass(frozen=True)
class AuditFinding:
    """Single audit finding with fixed non-sensitive detail text."""

    code: str
    record_id: str | None
    detail: str


@dataclass(frozen=True)
class AuditReport:
    """Summary of a read-only database provenance audit."""

    records_checked: int
    keys_checked: int
    chains_checked: int
    findings: list[AuditFinding]

    @property
    def ok(self) -> bool:
        """Return True when no audit findings were recorded."""
        return len(self.findings) == 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of the audit report."""
        return {
            "ok": self.ok,
            "records_checked": self.records_checked,
            "keys_checked": self.keys_checked,
            "chains_checked": self.chains_checked,
            "findings": [
                {
                    "code": f.code,
                    "record_id": f.record_id,
                    "detail": f.detail,
                }
                for f in self.findings
            ],
        }


def _finding(code: str, record_id: str | None) -> AuditFinding:
    return AuditFinding(code=code, record_id=record_id, detail=_DETAILS[code])


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX64 for ch in value)
    )


def _structure_ok(rec: dict[str, Any]) -> bool:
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


def audit_database(
    session: Session, *, max_records: int | None = None
) -> AuditReport:
    """Audit keys, stored records, signatures, and head chains without writing."""
    findings: list[AuditFinding] = []
    records_checked = 0
    keys_checked = 0
    chains_checked = 0

    try:
        key_rows = list(session.scalars(select(SigningKey).order_by(SigningKey.key_id)))
        keys_checked = len(key_rows)
        known_key_ids: set[str] = set()
        bad_key_ids: set[str] = set()

        for krow in key_rows:
            known_key_ids.add(krow.key_id)
            try:
                pub = signing.load_public_key_pem(
                    krow.public_key_pem.encode("utf-8")
                )
                if signing.key_id_for_public_key(pub) != krow.key_id:
                    bad_key_ids.add(krow.key_id)
                    findings.append(_finding("key_integrity", None))
            except signing.SigningError:
                bad_key_ids.add(krow.key_id)
                findings.append(_finding("key_integrity", None))

        checked_ids: set[str] = set()
        offset = 0
        while True:
            batch_limit = _BATCH_SIZE
            if max_records is not None:
                remaining = max_records - records_checked
                if remaining <= 0:
                    break
                batch_limit = min(_BATCH_SIZE, remaining)

            rows = list(
                session.scalars(
                    select(ProvenanceRecord)
                    .order_by(
                        ProvenanceRecord.created_at, ProvenanceRecord.record_id
                    )
                    .offset(offset)
                    .limit(batch_limit)
                )
            )
            if not rows:
                break
            offset += len(rows)

            for row in rows:
                records_checked += 1
                checked_ids.add(row.record_id)

                try:
                    rec = json.loads(row.record_json)
                except (json.JSONDecodeError, ValueError):
                    findings.append(_finding("record_json_unreadable", row.record_id))
                    continue

                if not isinstance(rec, dict):
                    findings.append(_finding("record_json_unreadable", row.record_id))
                    continue

                if not _structure_ok(rec):
                    findings.append(_finding("envelope_structure", row.record_id))
                    continue

                try:
                    computed_hash = records.compute_record_hash(rec)
                    canon_bytes = canonical.canonical_json_bytes(rec)
                except (TypeError, ValueError):
                    findings.append(_finding("envelope_structure", row.record_id))
                    continue

                if row.record_hash != computed_hash:
                    findings.append(_finding("record_hash_mismatch", row.record_id))

                if (
                    row.record_id != rec.get("record_id")
                    or row.file_sha256 != rec.get("file_sha256")
                    or row.parent_record_id != rec.get("parent_record_id")
                ):
                    findings.append(_finding("column_mismatch", row.record_id))

                if row.public_key_id not in known_key_ids:
                    findings.append(_finding("key_unknown", row.record_id))
                elif row.public_key_id in bad_key_ids:
                    findings.append(_finding("key_integrity", row.record_id))
                else:
                    try:
                        pub_key, _status = keymanager.get_verification_key(
                            session, row.public_key_id
                        )
                        if not signing.verify(pub_key, canon_bytes, row.signature):
                            findings.append(
                                _finding("signature_invalid", row.record_id)
                            )
                    except UnknownKeyError:
                        findings.append(_finding("key_unknown", row.record_id))
                    except KeyIntegrityError:
                        findings.append(_finding("key_integrity", row.record_id))

                if row.parent_record_id is not None:
                    parent_row = session.get(
                        ProvenanceRecord, row.parent_record_id
                    )
                    if parent_row is None:
                        findings.append(_finding("parent_missing", row.record_id))
                    else:
                        try:
                            parent_rec = json.loads(parent_row.record_json)
                            if not isinstance(parent_rec, dict):
                                raise ValueError("not dict")
                            parent_hash = records.compute_record_hash(parent_rec)
                        except (json.JSONDecodeError, TypeError, ValueError):
                            findings.append(
                                _finding("parent_link_broken", row.record_id)
                            )
                        else:
                            if rec.get("parent_record_hash") != parent_hash:
                                findings.append(
                                    _finding("parent_link_broken", row.record_id)
                                )

        parent_subq = select(ProvenanceRecord.parent_record_id).where(
            ProvenanceRecord.parent_record_id.is_not(None)
        )
        head_ids = list(
            session.scalars(
                select(ProvenanceRecord.record_id)
                .where(~ProvenanceRecord.record_id.in_(parent_subq))
                .order_by(
                    ProvenanceRecord.created_at, ProvenanceRecord.record_id
                )
            )
        )
        if max_records is not None:
            head_ids = [hid for hid in head_ids if hid in checked_ids]

        for head_id in head_ids:
            chains_checked += 1
            try:
                chain_res = versions.verify_record_chain(session, head_id)
                if not chain_res.chain_valid:
                    findings.append(_finding("chain_invalid", head_id))
            except Exception:
                findings.append(_finding("chain_invalid", head_id))
    finally:
        session.rollback()

    return AuditReport(
        records_checked=records_checked,
        keys_checked=keys_checked,
        chains_checked=chains_checked,
        findings=findings,
    )
