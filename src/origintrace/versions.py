"""Version history chain construction, verification, and registration."""

import dataclasses
import os
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy.orm import Session

from origintrace import keymanager, service
from origintrace.core import chain, records
from origintrace.core.verify import OUTCOME_EXACT_MATCH
from origintrace.db import repository
from origintrace.keymanager import KeyRetiredError, Signer, UnknownKeyError
from origintrace.service import ServiceError

_LIMITATION_MESSAGE = (
    "Version relationships are declared by whoever registered them. "
    "OriginTrace does not detect edits that were never registered."
)
_RETIRED_CHAIN_MESSAGE = (
    "Some records in this history were signed with a retired key. "
    "They were valid when issued; the key has since been rotated out."
)


class VersionError(ServiceError):
    """Base exception for provenance version-history errors."""


class ChainError(VersionError):
    """Raised when walking a provenance chain encounters a structural error."""


class RecordNotFoundError(VersionError):
    """Raised when a requested provenance record does not exist."""


def get_chain(session: Session, record_id: str) -> list[dict[str, Any]]:
    """Return signed envelopes from oldest ancestor to record_id."""
    current = repository.get_envelope(session, record_id)
    if current is None:
        raise RecordNotFoundError(f"Record {record_id} was not found.")

    seen: set[str] = {record_id}
    reversed_chain: list[dict[str, Any]] = [current]

    while True:
        record = current.get("record")
        parent_id = (
            record.get("parent_record_id")
            if isinstance(record, dict)
            else None
        )
        if parent_id is None:
            break
        if not isinstance(parent_id, str):
            raise ChainError("Malformed parent_record_id in provenance record.")
        if parent_id in seen:
            raise ChainError("Cycle detected in provenance version history.")
        if len(reversed_chain) >= chain.MAX_CHAIN_DEPTH:
            raise ChainError(
                f"Version history exceeds maximum depth of "
                f"{chain.MAX_CHAIN_DEPTH}."
            )

        parent_env = repository.get_envelope(session, parent_id)
        if parent_env is None:
            raise ChainError(
                f"Missing parent record {parent_id} in version history."
            )

        seen.add(parent_id)
        reversed_chain.append(parent_env)
        current = parent_env

    reversed_chain.reverse()
    return reversed_chain


def verify_record_chain(session: Session, record_id: str) -> chain.ChainResult:
    """Walk and cryptographically verify the version history for record_id."""
    try:
        envelopes = get_chain(session, record_id)
    except ChainError as exc:
        return chain.ChainResult(
            chain_valid=False,
            length=0,
            root_record_id=None,
            head_record_id=None,
            links=[],
            messages=[str(exc), _LIMITATION_MESSAGE],
        )

    key_statuses: dict[str, str] = {}

    def _resolve(key_id: str) -> Ed25519PublicKey | None:
        try:
            public_key, status = keymanager.get_verification_key(
                session, key_id
            )
        except (keymanager.UnknownKeyError, keymanager.KeyIntegrityError):
            return None
        key_statuses[key_id] = status
        return public_key

    result = chain.verify_chain(envelopes, _resolve)
    if "retired" in key_statuses.values():
        result = dataclasses.replace(
            result, messages=[*result.messages, _RETIRED_CHAIN_MESSAGE]
        )
    return result


def register_version(
    session: Session,
    signer: Signer,
    user_id: int,
    parent_record_id: str,
    file_path: str | os.PathLike[str],
    registered_by: str,
    *,
    relationship: str,
    note: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Register a new derived version extending an existing user record."""
    if relationship not in records.RELATIONSHIPS or relationship == "original":
        raise ValueError(
            "relationship must be a valid derived relationship, not 'original'"
        )

    key_row = repository.get_signing_key(session, signer.key_id)
    if key_row is None:
        raise UnknownKeyError(
            f"Signing key {signer.key_id} is not registered in the database."
        )
    if key_row["status"] == "retired":
        raise KeyRetiredError(f"Signing key {signer.key_id} is retired.")

    user_envelopes = repository.list_envelopes_for_user(session, user_id)
    parent_envelope = next(
        (
            env
            for env in user_envelopes
            if env.get("record", {}).get("record_id") == parent_record_id
        ),
        None,
    )
    if parent_envelope is None:
        raise repository.ParentNotFoundError(
            "Parent provenance record was not found for this user."
        )

    parent_verification = verify_record_chain(session, parent_record_id)
    if not parent_verification.chain_valid:
        raise VersionError(
            "The parent record's recorded history failed verification, "
            "so it cannot be extended."
        )

    envelope = records.create_signed_record(
        file_path,
        signer.private_key,
        registered_by,
        relationship=relationship,
        parent_envelope=parent_envelope,
        note=note,
        now=now,
    )

    parent_chain = get_chain(session, parent_record_id)

    def _resolve(key_id: str) -> Ed25519PublicKey | None:
        try:
            public_key, _status = keymanager.get_verification_key(
                session, key_id
            )
            return public_key
        except (keymanager.UnknownKeyError, keymanager.KeyIntegrityError):
            return None

    new_chain_check = chain.verify_chain([*parent_chain, envelope], _resolve)
    if not new_chain_check.chain_valid:
        raise VersionError(
            "The new version failed chain verification against its parent "
            "history."
        )

    record_id = repository.save_envelope(session, user_id, envelope)
    return {
        "record_id": record_id,
        "file_sha256": envelope["record"]["file_sha256"],
        "key_id": signer.key_id,
        "parent_record_id": parent_record_id,
        "relationship": relationship,
        "envelope": envelope,
    }


def verify_file_with_history(
    session: Session, file_path: str | os.PathLike[str]
) -> dict[str, Any]:
    """Verify file_path and attach verified version history for exact matches."""
    report = service.verify_file(session, file_path)
    any_broken_history = False

    for match in report["matches"]:
        if (
            match["result"]["outcome"] == OUTCOME_EXACT_MATCH
            and match["record_id"] is not None
        ):
            chain_result = verify_record_chain(session, match["record_id"])
            match["result"]["chain_valid"] = chain_result.chain_valid
            match["history"] = chain_result.to_dict()
            if not chain_result.chain_valid:
                any_broken_history = True
        else:
            match["history"] = None

    if any_broken_history:
        report["messages"].append(
            "A matching record was found, but its recorded version history "
            "failed verification. The file itself matches, but do not rely on "
            "its documented history."
        )

    return report
