"""Tests for GET /me/records filtering (q and relationship)."""

from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate


def test_me_records_filtering_and_isolation(
    tmp_path: Path, monkeypatch
) -> None:
    db_file = tmp_path / "filter.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    img1 = tmp_path / "1.png"
    img2 = tmp_path / "2.png"
    img3 = tmp_path / "3.png"
    Image.new("RGB", (12, 12), color=(10, 0, 0)).save(img1, format="PNG")
    Image.new("RGB", (12, 12), color=(0, 20, 0)).save(img2, format="PNG")
    Image.new("RGB", (12, 12), color=(0, 0, 30)).save(img3, format="PNG")

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "u1@example.com", "password": "ValidPassword-123!"},
        )
        client.post(
            "/auth/register",
            json={"email": "u2@example.com", "password": "ValidPassword-123!"},
        )
        t1 = client.post(
            "/auth/login",
            json={"email": "u1@example.com", "password": "ValidPassword-123!"},
        ).json()["access_token"]
        t2 = client.post(
            "/auth/login",
            json={"email": "u2@example.com", "password": "ValidPassword-123!"},
        ).json()["access_token"]

        with img1.open("rb") as fh:
            r1 = client.post(
                "/records",
                headers={"Authorization": f"Bearer {t1}"},
                files={"file": ("1.png", fh, "image/png")},
                data={"registered_by": "U1"},
            ).json()
        with img2.open("rb") as fh:
            r2 = client.post(
                f"/records/{r1['record_id']}/versions",
                headers={"Authorization": f"Bearer {t1}"},
                files={"file": ("2.png", fh, "image/png")},
                data={"registered_by": "U1", "relationship": "edit"},
            ).json()
        with img3.open("rb") as fh:
            r3 = client.post(
                "/records",
                headers={"Authorization": f"Bearer {t2}"},
                files={"file": ("3.png", fh, "image/png")},
                data={"registered_by": "U2"},
            ).json()

        prefix = r2["file_sha256"][:6]
        res = client.get(
            f"/me/records?q={prefix}&relationship=edit",
            headers={"Authorization": f"Bearer {t1}"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["total"] == 1
        assert len(body["items"]) == 1
        assert body["items"][0]["record_id"] == r2["record_id"]

        # Never leaks user 2's record
        u2_prefix = r3["file_sha256"][:6]
        res_other = client.get(
            f"/me/records?q={u2_prefix}",
            headers={"Authorization": f"Bearer {t1}"},
        )
        assert res_other.status_code == 200
        assert res_other.json()["total"] == 0

        # Invalid q and relationship -> 422
        assert (
            client.get(
                "/me/records?q=abc",
                headers={"Authorization": f"Bearer {t1}"},
            ).status_code
            == 422
        )
        assert (
            client.get(
                "/me/records?q=ZZZZ",
                headers={"Authorization": f"Bearer {t1}"},
            ).status_code
            == 422
        )
        assert (
            client.get(
                "/me/records?relationship=bogus",
                headers={"Authorization": f"Bearer {t1}"},
            ).status_code
            == 422
        )
