"""Ed25519 key management, signing, and signature verification."""

import base64
import binascii
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class SigningError(Exception):
    """Raised for unusable keys, invalid PEM data, or wrong passwords."""


def generate_private_key() -> Ed25519PrivateKey:
    """Generate a new Ed25519 private key."""
    return Ed25519PrivateKey.generate()


def private_key_to_pem(
    key: Ed25519PrivateKey, password: bytes | None = None
) -> bytes:
    """Serialize an Ed25519 private key to PKCS8 PEM format."""
    if password is not None:
        encryption: serialization.KeySerializationEncryption = (
            serialization.BestAvailableEncryption(password)
        )
    else:
        encryption = serialization.NoEncryption()

    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def load_private_key_pem(
    pem: bytes, password: bytes | None = None
) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PKCS8 PEM bytes."""
    try:
        key = serialization.load_pem_private_key(pem, password=password)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise SigningError("Failed to load Ed25519 private key.") from exc

    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("Private key is not an Ed25519 key.")
    return key


def public_key_to_pem(key: Ed25519PublicKey) -> bytes:
    """Serialize an Ed25519 public key to SubjectPublicKeyInfo PEM format."""
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key_pem(pem: bytes) -> Ed25519PublicKey:
    """Load an Ed25519 public key from SubjectPublicKeyInfo PEM bytes."""
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise SigningError("Failed to load Ed25519 public key.") from exc

    if not isinstance(key, Ed25519PublicKey):
        raise SigningError("Public key is not an Ed25519 key.")
    return key


def key_id_for_public_key(key: Ed25519PublicKey) -> str:
    """Return the first 16 lowercase hex chars of SHA-256 of raw public bytes."""
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def sign(private_key: Ed25519PrivateKey, message: bytes) -> str:
    """Sign message bytes with Ed25519 and return a padded ASCII base64 string."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    signature = private_key.sign(message)
    return base64.b64encode(signature).decode("ascii")


def verify(
    public_key: Ed25519PublicKey, message: bytes, signature_b64: str
) -> bool:
    """Verify a base64-encoded Ed25519 signature against message bytes."""
    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")
    if not isinstance(signature_b64, str):
        raise TypeError("signature_b64 must be a str")
    if not signature_b64:
        return False

    try:
        signature = base64.b64decode(
            signature_b64.encode("ascii"), validate=True
        )
    except (ValueError, UnicodeEncodeError, binascii.Error):
        return False

    if len(signature) != 64:
        return False

    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def write_private_key_file(
    path: str | os.PathLike[str],
    key: Ed25519PrivateKey,
    password: bytes | None = None,
) -> None:
    """Write a private key PEM to a new file without overwriting existing files."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    pem = private_key_to_pem(key, password=password)

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    # Note: POSIX file mode permissions (0o600) are not enforced on Windows.
    fd = os.open(target, flags, 0o600)
    try:
        handle = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        raise

    with handle:
        handle.write(pem)
