"""Tests for Ed25519 key management, signing, and verification."""

import base64
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from origintrace.core.canonical import canonical_json_bytes
from origintrace.core.signing import (
    SigningError,
    generate_private_key,
    key_id_for_public_key,
    load_private_key_pem,
    load_public_key_pem,
    private_key_to_pem,
    public_key_to_pem,
    sign,
    verify,
    write_private_key_file,
)


def test_sign_and_verify_round_trip() -> None:
    """Verify signing a message and verifying with its public key succeeds."""
    private_key = generate_private_key()
    public_key = private_key.public_key()
    message = b"origintrace provenance payload"

    signature = sign(private_key, message)

    assert isinstance(signature, str)
    raw_sig = base64.b64decode(signature.encode("ascii"), validate=True)
    assert len(raw_sig) == 64
    assert verify(public_key, message, signature) is True


def test_verify_rejects_altered_message_and_wrong_key() -> None:
    """Verify altered messages and wrong public keys return False."""
    key_a = generate_private_key()
    key_b = generate_private_key()
    message = b"original message"
    signature = sign(key_a, message)

    assert verify(key_a.public_key(), b"altered message", signature) is False
    assert verify(key_b.public_key(), message, signature) is False


def test_verify_rejects_tampered_or_malformed_signatures() -> None:
    """Verify tampered, empty, garbage, invalid base64, and wrong-length sigs."""
    private_key = generate_private_key()
    public_key = private_key.public_key()
    message = b"hello"
    signature = sign(private_key, message)

    replacement = "A" if signature[0] != "A" else "B"
    tampered = replacement + signature[1:]
    assert verify(public_key, message, tampered) is False

    short_valid_b64 = base64.b64encode(b"too-short").decode("ascii")
    for bad_sig in ("", "not-valid-base64!!!", "@@@@", short_valid_b64):
        assert verify(public_key, message, bad_sig) is False


def test_sign_is_deterministic() -> None:
    """Verify Ed25519 produces identical signatures for identical inputs."""
    private_key = generate_private_key()
    message = b"deterministic check"

    assert sign(private_key, message) == sign(private_key, message)


def test_rfc8032_vector_1() -> None:
    """Verify Ed25519 implementation against RFC 8032 test vector 1."""
    private_key = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc4"
            "4449c5697b326919703bac031cae7f60"
        )
    )
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    assert raw_public.hex() == (
        "d75a980182b10ab7d54bfed3c964073a"
        "0ee172f3daa62325af021a68f707511a"
    )

    sig_b64 = sign(private_key, b"")
    sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    assert sig_bytes.hex() == (
        "e5564300c360ac729086e2cc806e828a"
        "84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46b"
        "d25bf5f0595bbe24655141438e7a100b"
    )


def test_private_key_pem_round_trip() -> None:
    """Verify unencrypted private key PEM round-trips and signs validly."""
    private_key = generate_private_key()
    pem = private_key_to_pem(private_key)
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")

    loaded = load_private_key_pem(pem)
    message = b"round trip message"
    signature = sign(loaded, message)
    assert verify(private_key.public_key(), message, signature) is True


def test_encrypted_private_key_pem_round_trip() -> None:
    """Verify encrypted PEM loads with correct password and rejects others."""
    private_key = generate_private_key()
    password = b"strong-passphrase"
    pem = private_key_to_pem(private_key, password=password)

    loaded = load_private_key_pem(pem, password=password)
    assert verify(private_key.public_key(), b"msg", sign(loaded, b"msg")) is True

    with pytest.raises(SigningError):
        load_private_key_pem(pem, password=b"wrong-passphrase")

    with pytest.raises(SigningError):
        load_private_key_pem(pem, password=None)


def test_public_key_pem_round_trip() -> None:
    """Verify public key PEM round-trips and never contains PRIVATE."""
    private_key = generate_private_key()
    public_key = private_key.public_key()
    pem = public_key_to_pem(public_key)

    assert b"PRIVATE" not in pem
    loaded = load_public_key_pem(pem)
    signature = sign(private_key, b"public check")
    assert verify(loaded, b"public check", signature) is True


def test_load_pem_rejects_garbage_and_non_ed25519_keys() -> None:
    """Verify garbage bytes and RSA keys raise SigningError."""
    with pytest.raises(SigningError):
        load_private_key_pem(b"not a valid pem")

    with pytest.raises(SigningError):
        load_public_key_pem(b"not a valid pem")

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with pytest.raises(SigningError):
        load_private_key_pem(rsa_pem)


def test_key_id_for_public_key() -> None:
    """Verify key_id_for_public_key format, stability, and uniqueness."""
    key_1 = generate_private_key().public_key()
    key_2 = generate_private_key().public_key()

    key_id_1 = key_id_for_public_key(key_1)
    key_id_1_again = key_id_for_public_key(key_1)
    key_id_2 = key_id_for_public_key(key_2)

    assert len(key_id_1) == 16
    assert key_id_1 == key_id_1.lower()
    assert all(ch in "0123456789abcdef" for ch in key_id_1)
    assert key_id_1 == key_id_1_again
    assert key_id_1 != key_id_2


def test_write_private_key_file_no_overwrite(tmp_path: Path) -> None:
    """Verify write_private_key_file creates parent dirs and refuses overwrite."""
    private_key = generate_private_key()
    key_path = tmp_path / "nested" / "keys" / "signing.pem"

    write_private_key_file(key_path, private_key)
    original_bytes = key_path.read_bytes()

    loaded = load_private_key_pem(original_bytes)
    assert verify(private_key.public_key(), b"data", sign(loaded, b"data")) is True

    other_key = generate_private_key()
    with pytest.raises(FileExistsError):
        write_private_key_file(key_path, other_key)

    assert key_path.read_bytes() == original_bytes


def test_type_errors_for_non_bytes_and_non_str() -> None:
    """Verify TypeError when message is str or signature_b64 is not str."""
    private_key = generate_private_key()
    public_key = private_key.public_key()

    with pytest.raises(TypeError):
        sign(private_key, "not bytes")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        verify(public_key, "not bytes", "AAAA")  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        verify(public_key, b"bytes", b"AAAA")  # type: ignore[arg-type]


def test_signing_canonical_record_survives_key_reordering() -> None:
    """Verify canonical JSON signing is invariant to dictionary key order."""
    private_key = generate_private_key()
    record_v1 = {"sha256": "abc123", "meta": {"width": 100, "height": 200}}
    record_v2 = {"meta": {"height": 200, "width": 100}, "sha256": "abc123"}

    signature = sign(private_key, canonical_json_bytes(record_v1))
    assert verify(
        private_key.public_key(), canonical_json_bytes(record_v2), signature
    ) is True
