"""Password hashing, validation, and bearer token helpers (stdlib only)."""

import base64
import hashlib
import hmac
import secrets
from typing import Any

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_SALT_BYTES = 16
SCRYPT_KEY_BYTES = 32
SCRYPT_MAXMEM = 128 * 1024 * 1024

MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128
TOKEN_BYTES = 32

_DUMMY_HASH: str | None = None


def _b64url_nopad_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_nopad_decode(text: str) -> bytes:
    if not text or "=" in text:
        raise ValueError("Invalid unpadded base64url string")
    padded = text + ("=" * (-len(text) % 4))
    return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)


def validate_password(password: Any, email: str | None = None) -> None:
    """Validate password type, length, characters, and email distinctness."""
    if not isinstance(password, str):
        raise ValueError("Password must be a string.")
    if "\x00" in password:
        raise ValueError("Password must not contain NUL characters.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at most {MAX_PASSWORD_LENGTH} characters long."
        )
    if not password.strip():
        raise ValueError("Password must not be whitespace only.")
    if (
        isinstance(email, str)
        and password.strip().lower() == email.strip().lower()
    ):
        raise ValueError("Password must not match your email address.")


def hash_password(password: str) -> str:
    """Validate and hash password using scrypt with a fresh random salt."""
    validate_password(password)
    salt = secrets.token_bytes(SCRYPT_SALT_BYTES)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_KEY_BYTES,
    )
    return (
        f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}"
        f"${_b64url_nopad_encode(salt)}${_b64url_nopad_encode(derived)}"
    )


def verify_password(password: Any, stored: Any) -> bool:
    """Verify a password against a stored scrypt hash without raising."""
    if not isinstance(password, str) or not isinstance(stored, str):
        return False
    if len(password) > MAX_PASSWORD_LENGTH or "\x00" in password:
        return False

    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False

    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        if not (2**10 <= n <= 2**20) or (n & (n - 1)) != 0:
            return False
        if not (1 <= r <= 16) or not (1 <= p <= 4):
            return False
        salt = _b64url_nopad_decode(parts[4])
        expected = _b64url_nopad_decode(parts[5])
        if not (8 <= len(salt) <= 64) or not (16 <= len(expected) <= 64):
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except Exception:
        return False

    return hmac.compare_digest(derived, expected)


def dummy_verify(password: Any) -> None:
    """Perform a constant-cost dummy password verification and discard result."""
    global _DUMMY_HASH
    try:
        if _DUMMY_HASH is None:
            _DUMMY_HASH = hash_password("dummy-verification-placeholder")
        verify_password(password, _DUMMY_HASH)
    except Exception:
        pass


def generate_token() -> str:
    """Generate a cryptographically random URL-safe bearer token."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def hash_token(token: str) -> str:
    """Return the lowercase hex SHA-256 digest of a bearer token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
