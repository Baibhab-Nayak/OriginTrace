"""Pytest fixtures for OriginTrace API tests."""

import io
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image

from origintrace import security
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate


@pytest.fixture(autouse=True)
def _fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use low scrypt cost in API tests for fast execution."""
    monkeypatch.setattr(security, "SCRYPT_N", 2**10)


@pytest.fixture()
def temp_upload_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Redirect tempfile.tempdir to a dedicated folder for cleanup checks."""
    folder = tmp_path / "req_tmp"
    folder.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


@pytest.fixture()
def signing_key_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Write a temporary Ed25519 signing key and set SIGNING_KEY_PATH."""
    key_path = tmp_path / "keys" / "signing_key.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))
    return key_path


@pytest.fixture()
def db_url(tmp_path: Path) -> str:
    """Create and migrate a temporary file-based SQLite database."""
    url = f"sqlite:///{(tmp_path / 'api_test.db').as_posix()}"
    migrate.upgrade_to_head(url)
    return url


@pytest.fixture()
def db_file_path(tmp_path: Path) -> Path:
    """Return the Path to the temporary API SQLite database file."""
    return tmp_path / "api_test.db"


@pytest.fixture()
def app(
    db_url: str, signing_key_path: Path, temp_upload_dir: Path
) -> FastAPI:
    """Return a configured FastAPI application with rate limiting disabled."""
    _ = signing_key_path, temp_upload_dir
    return create_app(db_url, rate_limiter=RateLimiter(enabled=False))


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    """Yield a TestClient running the application lifespan."""
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def make_png() -> Callable[[tuple[int, int, int], tuple[int, int]], bytes]:
    """Return a factory generating PNG bytes of a given color and size."""

    def _build(
        color: tuple[int, int, int] = (10, 20, 30),
        size: tuple[int, int] = (24, 24),
    ) -> bytes:
        buf = io.BytesIO()
        Image.new("RGB", size, color=color).save(buf, format="PNG")
        return buf.getvalue()

    return _build


@pytest.fixture()
def auth_headers_factory(
    client: TestClient,
) -> Callable[[str, str], dict[str, str]]:
    """Return a helper that registers and logs in a user, returning auth headers."""

    def _make_headers(
        email: str = "user@example.com",
        password: str = "Strong-Pass-123",
    ) -> dict[str, str]:
        client.post(
            "/auth/register", json={"email": email, "password": password}
        )
        login_res = client.post(
            "/auth/login", json={"email": email, "password": password}
        )
        token = login_res.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    return _make_headers


@pytest.fixture()
def user_a_headers(
    auth_headers_factory: Callable[[str, str], dict[str, str]],
) -> dict[str, str]:
    """Authorization headers for user A."""
    return auth_headers_factory("usera@example.com", "UserA-Secret-123")


@pytest.fixture()
def user_b_headers(
    auth_headers_factory: Callable[[str, str], dict[str, str]],
) -> dict[str, str]:
    """Authorization headers for user B."""
    return auth_headers_factory("userb@example.com", "UserB-Secret-123")
