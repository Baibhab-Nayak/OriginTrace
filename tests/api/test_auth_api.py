"""Tests for authentication API endpoints (/auth/register, login, logout, me)."""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from origintrace import security
from origintrace.db import auth_repository


def test_register_success_normalization_and_secret_safety(
    client: TestClient, db_file_path: Path
) -> None:
    """Verify registration, email normalization, duplicate 409, and scrypt hash."""
    password = "Strong-Password-123"
    res = client.post(
        "/auth/register",
        json={"email": "  Alice@Example.COM ", "password": password},
    )
    assert res.status_code == 201
    data = res.json()
    assert set(data.keys()) == {"id", "email", "created_at"}
    assert data["email"] == "alice@example.com"
    assert "password" not in res.text

    db_bytes = db_file_path.read_bytes()
    assert password.encode("utf-8") not in db_bytes

    with sqlite3.connect(db_file_path) as conn:
        pw_hash = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?", (data["id"],)
        ).fetchone()[0]
    assert pw_hash.startswith("scrypt$")

    dup = client.post(
        "/auth/register",
        json={"email": "ALICE@example.com", "password": password},
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "conflict"


@pytest.mark.parametrize(
    "payload",
    [
        {"email": "a@b.com", "password": "short"},
        {"email": "a@b.com", "password": "a" * 129},
        {"email": "a@b.com", "password": "            "},
        {"email": "a@b.com", "password": "a@b.com"},
        {"email": "", "password": "Strong-Password-123"},
        {"email": "nope", "password": "Strong-Password-123"},
        {"email": "a@", "password": "Strong-Password-123"},
        {"email": "@b", "password": "Strong-Password-123"},
        {"email": "a@b@c", "password": "Strong-Password-123"},
        {"email": "a@b.com"},
        {"email": "a@b.com", "password": "Strong-Password-123", "extra": 1},
    ],
)
def test_register_rejections_do_not_echo_values(
    client: TestClient, payload: dict[str, object]
) -> None:
    """Verify invalid registration payloads return 422 without echoing values."""
    res = client.post("/auth/register", json=payload)
    assert res.status_code == 422
    pw = payload.get("password")
    if isinstance(pw, str) and len(pw) > 3:
        assert pw not in res.text


def test_login_token_storage_failures_and_timing_safety(
    client: TestClient,
    db_file_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify login token issuance, hash-only storage, and timing safety."""
    password = "Valid-Password-999"
    client.post(
        "/auth/register",
        json={"email": "bob@example.com", "password": password},
    )

    res = client.post(
        "/auth/login",
        json={"email": "  BOB@Example.COM ", "password": password},
    )
    assert res.status_code == 200
    body = res.json()
    assert set(body.keys()) == {"access_token", "token_type", "expires_at"}
    assert body["token_type"] == "bearer"
    token = body["access_token"]
    assert len(token) >= 43

    assert token.encode("utf-8") not in db_file_path.read_bytes()
    with sqlite3.connect(db_file_path) as conn:
        stored_hashes = [
            r[0]
            for r in conn.execute("SELECT token_hash FROM auth_tokens").fetchall()
        ]
    assert security.hash_token(token) in stored_hashes

    res_wrong = client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "Wrong-Password-999"},
    )
    res_unknown = client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "Wrong-Password-999"},
    )
    assert res_wrong.status_code == 401
    assert res_unknown.status_code == 401
    assert res_wrong.json() == res_unknown.json()

    assert client.post("/auth/login", json={"email": "bob@example.com"}).status_code == 422

    verify_calls = 0
    dummy_calls = 0
    orig_verify = security.verify_password
    orig_dummy = security.dummy_verify

    def counted_verify(pw, stored):
        nonlocal verify_calls
        verify_calls += 1
        return orig_verify(pw, stored)

    def counted_dummy(pw):
        nonlocal dummy_calls
        dummy_calls += 1
        return orig_dummy(pw)

    monkeypatch.setattr(security, "verify_password", counted_verify)
    monkeypatch.setattr(security, "dummy_verify", counted_dummy)

    client.post(
        "/auth/login",
        json={"email": "unknown@example.com", "password": "Some-Password-123"},
    )
    assert dummy_calls == 1
    assert verify_calls == 1  # dummy_verify calls verify_password once internally

    verify_calls = 0
    dummy_calls = 0
    client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "Wrong-Password-999"},
    )
    assert dummy_calls == 0
    assert verify_calls == 1


def test_auth_me_logout_expiry_isolation_and_no_secret_logs(
    client: TestClient,
    db_file_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify /auth/me, /auth/logout, token expiry cleanup, and user isolation."""
    pw1 = "UserOne-Secret-123"
    pw2 = "UserTwo-Secret-456"
    client.post("/auth/register", json={"email": "u1@example.com", "password": pw1})
    client.post("/auth/register", json={"email": "u2@example.com", "password": pw2})

    t1 = client.post(
        "/auth/login", json={"email": "u1@example.com", "password": pw1}
    ).json()["access_token"]
    t1_second = client.post(
        "/auth/login", json={"email": "u1@example.com", "password": pw1}
    ).json()["access_token"]
    t2 = client.post(
        "/auth/login", json={"email": "u2@example.com", "password": pw2}
    ).json()["access_token"]
    assert t1 != t1_second

    me1 = client.get("/auth/me", headers={"Authorization": f"Bearer {t1}"})
    assert me1.status_code == 200
    assert me1.json()["email"] == "u1@example.com"
    assert "password_hash" not in me1.text

    me2 = client.get("/auth/me", headers={"Authorization": f"Bearer {t2}"})
    assert me2.status_code == 200
    assert me2.json()["email"] == "u2@example.com"

    # Various invalid auth headers -> identical 401 + WWW-Authenticate: Bearer
    expected_401 = client.get("/auth/me")
    assert expected_401.status_code == 401
    assert expected_401.headers.get("WWW-Authenticate") == "Bearer"

    for bad_hdr in (
        {"Authorization": "Bearer"},
        {"Authorization": "Basic xyz"},
        {"Authorization": f"Bearer {security.generate_token()}"},
        {"Authorization": f"Bearer {'x' * 500}"},
    ):
        r = client.get("/auth/me", headers=bad_hdr)
        assert r.status_code == 401
        assert r.headers.get("WWW-Authenticate") == "Bearer"
        assert r.json() == expected_401.json()

    # Logout revokes t1 only; t1_second still works
    out = client.post("/auth/logout", headers={"Authorization": f"Bearer {t1}"})
    assert out.status_code == 204
    assert (
        client.get("/auth/me", headers={"Authorization": f"Bearer {t1}"}).json()
        == expected_401.json()
    )
    assert (
        client.post(
            "/auth/logout", headers={"Authorization": f"Bearer {t1}"}
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/auth/me", headers={"Authorization": f"Bearer {t1_second}"}
        ).status_code
        == 200
    )

    # Expire t1_second in DB -> 401 and deleted on next login
    past = auth_repository.utc_str(datetime.now(timezone.utc) - timedelta(hours=1))
    t1_second_hash = security.hash_token(t1_second)
    with sqlite3.connect(db_file_path) as conn:
        conn.execute(
            "UPDATE auth_tokens SET expires_at = ? WHERE token_hash = ?",
            (past, t1_second_hash),
        )
        conn.commit()

    assert (
        client.get(
            "/auth/me", headers={"Authorization": f"Bearer {t1_second}"}
        ).status_code
        == 401
    )

    client.post(
        "/auth/login", json={"email": "u1@example.com", "password": pw1}
    )
    with sqlite3.connect(db_file_path) as conn:
        remaining = conn.execute(
            "SELECT token_hash FROM auth_tokens WHERE token_hash = ?",
            (t1_second_hash,),
        ).fetchall()
    assert remaining == []

    captured = capsys.readouterr()
    for secret in (pw1, pw2, t1, t1_second, t2):
        assert secret not in captured.out
        assert secret not in captured.err
        assert secret not in caplog.text
