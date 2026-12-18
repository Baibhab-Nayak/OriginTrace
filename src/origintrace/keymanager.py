"""Server signing key lifecycle, rotation, and verification key lookup."""

import dataclasses
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from sqlalchemy.orm import Session

from origintrace.core.signing import (
    SigningError,
    generate_private_key,
    key_id_for_public_key,
    load_private_key_pem,
    load_public_key_pem,
    public_key_to_pem,
    write_private_key_file,
)
from origintrace.core.verify import (
    OUTCOME_INSUFFICIENT,
    VerificationResult,
    verify_hash_against_envelope,
)
from origintrace.db import repository


class KeyManagerError(Exception):
    """Base exception for key management errors."""


class KeyRetiredError(KeyManagerError):
    """Raised when attempting to sign with a retired key."""


class UnknownKeyError(KeyManagerError):
    """Raised when a requested key_id is not registered in the database."""


class KeyIntegrityError(KeyManagerError):
    """Raised when a stored public key does not match its expected key_id."""


class KeyFilePermissionError(KeyManagerError):
    """Raised on POSIX systems when a private key file has group/other perms."""


@dataclass(frozen=True)
class Signer:
    """Loaded Ed25519 signing key paired with its key_id."""

    private_key: Ed25519PrivateKey
    key_id: str

    def __repr__(self) -> str:
        return f"Signer(key_id={self.key_id!r})"


def get_key_path() -> str:
    """Return SIGNING_KEY_PATH at call time, or the default key path."""
    return os.environ.get("SIGNING_KEY_PATH") or "keys/signing_key.pem"


def get_key_password() -> bytes | None:
    """Return SIGNING_KEY_PASSWORD as UTF-8 bytes, or None if unset or empty."""
    raw = os.environ.get("SIGNING_KEY_PASSWORD")
    return raw.encode("utf-8") if raw else None


def check_key_file_permissions(path: str | os.PathLike[str]) -> None:
    """Verify restrictive key file permissions on POSIX systems."""
    file_stat = Path(path).stat()
    # Windows does not use POSIX permission mode bits; skip mode check there.
    if os.name != "nt":
        if stat.S_IMODE(file_stat.st_mode) & 0o077:
            raise KeyFilePermissionError(
                "Private key file has group or other permissions set; "
                "expected 0o600 or stricter."
            )


def load_signer(
    session: Session,
    key_path: str | os.PathLike[str] | None = None,
    password: bytes | None = None,
) -> Signer:
    """Load an Ed25519 signing key and ensure its public half is active in DB."""
    resolved_path = Path(key_path) if key_path is not None else Path(get_key_path())
    resolved_password = (
        password if password is not None else get_key_password()
    )

    check_key_file_permissions(resolved_path)
    pem_bytes = resolved_path.read_bytes()
    private_key = load_private_key_pem(pem_bytes, password=resolved_password)

    public_key = private_key.public_key()
    key_id = key_id_for_public_key(public_key)
    pub_pem = public_key_to_pem(public_key).decode("utf-8")

    existing = repository.get_signing_key(session, key_id)
    if existing is None:
        repository.add_signing_key(session, key_id, pub_pem, status="active")
    elif existing["status"] == "retired":
        raise KeyRetiredError(f"Signing key {key_id} has been retired.")
    elif existing["public_key_pem"] != pub_pem:
        raise KeyIntegrityError(
            f"Stored public key for {key_id} does not match the key file."
        )

    return Signer(private_key=private_key, key_id=key_id)


def get_verification_key(
    session: Session, public_key_id: str
) -> tuple[Ed25519PublicKey, str]:
    """Look up a registered public key (active or retired) and verify integrity."""
    row = repository.get_signing_key(session, public_key_id)
    if row is None:
        raise UnknownKeyError(f"Unknown signing key ID: {public_key_id}")

    public_key = load_public_key_pem(row["public_key_pem"].encode("utf-8"))
    if key_id_for_public_key(public_key) != public_key_id:
        raise KeyIntegrityError(
            f"Stored public key for {public_key_id} failed integrity check."
        )
    return public_key, row["status"]


def verify_stored_envelope(
    session: Session, envelope: Any, file_sha256: str
) -> tuple[VerificationResult, str | None]:
    """Verify a stored envelope against the key named by its public_key_id."""
    if not isinstance(envelope, dict) or not isinstance(
        envelope.get("public_key_id"), str
    ):
        return (
            VerificationResult(
                outcome=OUTCOME_INSUFFICIENT,
                file_hash_matches=False,
                signature_valid=False,
                record_hash_valid=False,
                chain_valid=None,
                record_id=None,
                messages=[
                    "There is not enough trustworthy evidence: "
                    "the provenance record is malformed or missing a key ID."
                ],
            ),
            None,
        )

    try:
        public_key, status = get_verification_key(
            session, envelope["public_key_id"]
        )
    except (UnknownKeyError, KeyIntegrityError, SigningError) as exc:
        return (
            VerificationResult(
                outcome=OUTCOME_INSUFFICIENT,
                file_hash_matches=False,
                signature_valid=False,
                record_hash_valid=False,
                chain_valid=None,
                record_id=None,
                messages=[f"There is not enough trustworthy evidence: {exc}"],
            ),
            None,
        )

    result = verify_hash_against_envelope(file_sha256, envelope, public_key)
    if status == "retired" and result.outcome != OUTCOME_INSUFFICIENT:
        retired_msg = (
            "This record was signed with a retired key. "
            "It was valid when issued; the key has since been rotated out."
        )
        result = dataclasses.replace(
            result, messages=[*result.messages, retired_msg]
        )
    return result, status


def rotate_signing_key(
    session: Session,
    old_key_id: str,
    new_key_path: str | os.PathLike[str],
    new_password: bytes | None = None,
) -> str:
    """Generate and register a new active key, retire the old key, and write PEM."""
    old_row = repository.get_signing_key(session, old_key_id)
    if old_row is None:
        raise UnknownKeyError(f"Unknown signing key ID: {old_key_id}")
    if old_row["status"] != "active":
        raise KeyManagerError(f"Signing key {old_key_id} is already retired.")

    new_private_key = generate_private_key()
    new_public_key = new_private_key.public_key()
    new_key_id = key_id_for_public_key(new_public_key)
    new_pub_pem = public_key_to_pem(new_public_key).decode("utf-8")

    repository.add_signing_key(session, new_key_id, new_pub_pem, status="active")
    repository.retire_signing_key(session, old_key_id)

    # Write the private key last so any FileExistsError/OSError allows the
    # caller's session_scope to roll back the database changes cleanly.
    write_private_key_file(new_key_path, new_private_key, password=new_password)
    return new_key_id
