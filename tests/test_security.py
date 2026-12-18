"""Tests for password hashing, validation, and token helpers."""

from pathlib import Path

import pytest

from origintrace import security

SECURITY_PY_PATH = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "origintrace"
    / "security.py"
)


def test_default_security_constants_and_purity() -> None:
    """Verify default scrypt/password constants and stdlib-only imports."""
    assert security.SCRYPT_N >= 2**15
    assert security.SCRYPT_R == 8
    assert security.MIN_PASSWORD_LENGTH >= 10

    source = SECURITY_PY_PATH.read_text(encoding="utf-8")
    for forbidden in ("origintrace", "fastapi", "sqlalchemy"):
        assert forbidden not in source


def test_hash_and_verify_password_round_trip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify scrypt hashing, random salts, non-ASCII, and failure cases."""
    monkeypatch.setattr(security, "SCRYPT_N", 2**10)

    pw = "Valid-Pass-123"
    h1 = security.hash_password(pw)
    h2 = security.hash_password(pw)
    assert h1 != h2
    assert h1.startswith("scrypt$")
    assert pw not in h1

    assert security.verify_password(pw, h1) is True
    assert security.verify_password("Valid-Pass-124", h1) is False
    assert security.verify_password("wrong", h1) is False
    assert security.verify_password("", h1) is False

    non_ascii = "pässwörd-日本語-ok"
    assert security.verify_password(non_ascii, security.hash_password(non_ascii))


def test_verify_password_rejects_malformed_and_extreme_params(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify verify_password returns False and never raises on bad inputs."""
    monkeypatch.setattr(security, "SCRYPT_N", 2**10)
    valid_hash = security.hash_password("Valid-Pass-123")

    bad_stored_cases = [
        None,
        b"bytes",
        123,
        "",
        "garbage",
        "scrypt$1$2",
        "bcrypt$1024$8$1$aaaa$bbbb",
        f"scrypt${2**25}$8$1$aaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbb",
        "scrypt$1025$8$1$aaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbb",
        "scrypt$1024$0$1$aaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbb",
        "scrypt$1024$8$1$!!!$???",
    ]
    for stored in bad_stored_cases:
        assert security.verify_password("Valid-Pass-123", stored) is False

    for bad_pw in (None, b"bytes", 42, "x" * (security.MAX_PASSWORD_LENGTH + 1)):
        assert security.verify_password(bad_pw, valid_hash) is False


def test_validate_password_and_dummy_verify(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify password policy checks and non-raising dummy_verify."""
    monkeypatch.setattr(security, "SCRYPT_N", 2**10)
    security.validate_password("good-pass-12")

    bad_passwords = [
        ("short", None),
        ("a" * (security.MAX_PASSWORD_LENGTH + 1), None),
        ("            ", None),
        ("good-pass-\x00-12", None),
        (123456789012, None),
        ("Alice@Example.COM", "alice@example.com"),
    ]
    for bad_pw, email in bad_passwords:
        with pytest.raises(ValueError) as exc_info:
            security.validate_password(bad_pw, email=email)
        if isinstance(bad_pw, str):
            assert bad_pw not in str(exc_info.value)

    with pytest.raises(ValueError):
        security.hash_password("short")

    assert security.dummy_verify(None) is None
    assert security.dummy_verify("anything-here") is None


def test_tokens_are_random_urlsafe_and_hashed_deterministically() -> None:
    """Verify generate_token and hash_token behavior."""
    t1 = security.generate_token()
    t2 = security.generate_token()
    assert t1 != t2
    assert len(t1) >= 43
    assert all(ch.isalnum() or ch in "-_" for ch in t1)

    h1 = security.hash_token(t1)
    h1_again = security.hash_token(t1)
    h2 = security.hash_token(t2)
    assert h1 == h1_again
    assert h1 != h2
    assert len(h1) == 64
    assert h1 == h1.lower()
