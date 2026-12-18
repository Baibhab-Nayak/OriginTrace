"""Tests for POST /auth/password and POST /auth/logout-all."""

import logging
from pathlib import Path

from fastapi.testclient import TestClient

from origintrace.api.main import create_app
from origintrace.api.ratelimit import DEFAULT_RULES, RateLimiter
from origintrace.db import migrate


def _login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return res.json()["access_token"]


def test_password_change_session_revocation_and_logout_all(
    tmp_path: Path, caplog
) -> None:
    db_file = tmp_path / "account.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    pw1 = "InitialPassword-123!"
    pw2 = "UpdatedPassword-456!"

    with caplog.at_level(logging.INFO, logger="origintrace"):
        with TestClient(app) as client:
            client.post(
                "/auth/register", json={"email": "a@example.com", "password": pw1}
            )
            client.post(
                "/auth/register", json={"email": "b@example.com", "password": pw1}
            )

            tok_a1 = _login(client, "a@example.com", pw1)
            tok_a2 = _login(client, "a@example.com", pw1)
            tok_b = _login(client, "b@example.com", pw1)

            # Weak and identical passwords give 422 without echoing value
            weak = client.post(
                "/auth/password",
                headers={"Authorization": f"Bearer {tok_a1}"},
                json={"current_password": pw1, "new_password": "short"},
            )
            assert weak.status_code == 422
            assert "short" not in weak.text

            same = client.post(
                "/auth/password",
                headers={"Authorization": f"Bearer {tok_a1}"},
                json={"current_password": pw1, "new_password": pw1},
            )
            assert same.status_code == 422
            assert pw1 not in same.text

            # Wrong current password gives 403
            wrong = client.post(
                "/auth/password",
                headers={"Authorization": f"Bearer {tok_a1}"},
                json={"current_password": "WrongPassword-999!", "new_password": pw2},
            )
            assert wrong.status_code == 403
            assert wrong.json()["error"]["code"] == "invalid_credentials"

            # Change password -> 204, current token survives, other dies
            ok = client.post(
                "/auth/password",
                headers={"Authorization": f"Bearer {tok_a1}"},
                json={"current_password": pw1, "new_password": pw2},
            )
            assert ok.status_code == 204
            assert ok.content == b""

            assert (
                client.get(
                    "/auth/me", headers={"Authorization": f"Bearer {tok_a1}"}
                ).status_code
                == 200
            )
            assert (
                client.get(
                    "/auth/me", headers={"Authorization": f"Bearer {tok_a2}"}
                ).status_code
                == 401
            )
            assert (
                client.get(
                    "/auth/me", headers={"Authorization": f"Bearer {tok_b}"}
                ).status_code
                == 200
            )

            # Old password fails, new password works
            assert (
                client.post(
                    "/auth/login", json={"email": "a@example.com", "password": pw1}
                ).status_code
                == 401
            )
            tok_a3 = _login(client, "a@example.com", pw2)

            # logout-all revokes all tokens for user A including current
            la = client.post(
                "/auth/logout-all", headers={"Authorization": f"Bearer {tok_a1}"}
            )
            assert la.status_code == 204
            assert (
                client.get(
                    "/auth/me", headers={"Authorization": f"Bearer {tok_a1}"}
                ).status_code
                == 401
            )
            assert (
                client.get(
                    "/auth/me", headers={"Authorization": f"Bearer {tok_a3}"}
                ).status_code
                == 401
            )
            # User B unaffected
            assert (
                client.get(
                    "/auth/me", headers={"Authorization": f"Bearer {tok_b}"}
                ).status_code
                == 200
            )

    db_bytes = db_file.read_bytes()
    assert pw1.encode("utf-8") not in db_bytes
    assert pw2.encode("utf-8") not in db_bytes
    assert pw1 not in caplog.text
    assert pw2 not in caplog.text


def test_password_change_throttled_after_failures(tmp_path: Path) -> None:
    db_file = tmp_path / "throttle.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    limiter = RateLimiter(
        enabled=True,
        rules={**DEFAULT_RULES, "login_email_failures": (2, 60)},
    )
    app = create_app(db_url, rate_limiter=limiter)
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "t@example.com", "password": "ValidPassword-123!"},
        )
        tok = _login(client, "t@example.com", "ValidPassword-123!")
        for _ in range(2):
            r = client.post(
                "/auth/password",
                headers={"Authorization": f"Bearer {tok}"},
                json={
                    "current_password": "WrongPassword-123!",
                    "new_password": "AnotherPassword-456!",
                },
            )
            assert r.status_code == 403

        throttled = client.post(
            "/auth/password",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "current_password": "ValidPassword-123!",
                "new_password": "AnotherPassword-456!",
            },
        )
        assert throttled.status_code == 429
