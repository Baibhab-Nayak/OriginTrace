"""Security hardening tests for injection, decompression bombs, races, and limits."""

import concurrent.futures
import io
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter


def test_injection_text_is_inert_and_bad_emails_rejected(
    client: TestClient,
    db_file_path: Path,
    user_a_headers: dict[str, str],
    make_png,
) -> None:
    """Verify injection strings are stored literally as inert JSON and DB stays intact."""
    payloads = [
        "'; DROP TABLE users;--",
        "<script>alert(1)</script>",
        "{{7*7}}",
        "${jndi:ldap://x}",
        "../../etc/passwd",
    ]
    for idx, text_val in enumerate(payloads):
        img = make_png((idx + 1, 20, 30), (16 + idx, 16))
        res = client.post(
            "/records",
            headers=user_a_headers,
            files={"file": (f"img{idx}.png", img, "image/png")},
            data={"registered_by": text_val, "note": text_val},
        )
        assert res.status_code == 201
        assert res.headers["content-type"].startswith("application/json")
        body = res.json()
        assert body["envelope"]["record"]["registered_by"] == text_val
        assert body["envelope"]["record"]["declared_note"] == text_val

        got = client.get(
            f"/records/{body['record_id']}", headers=user_a_headers
        )
        assert got.status_code == 200
        assert got.json()["record"]["registered_by"] == text_val
        assert got.json()["record"]["declared_note"] == text_val

    with sqlite3.connect(db_file_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= 1
        assert (
            conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
            == len(payloads)
        )

    for bad_email in (
        "'; DROP TABLE users;--",
        "",
        "nope",
        "a@",
        "@b",
        "a@b@c",
    ):
        assert (
            client.post(
                "/auth/register",
                json={"email": bad_email, "password": "Strong-Pass-123"},
            ).status_code
            == 422
        )


def test_unicode_normalization_and_disallowed_chars(
    client: TestClient, user_a_headers: dict[str, str], make_png
) -> None:
    """Verify NFC normalization, newline conversion, and 422 on control/bidi chars."""
    img = make_png((10, 10, 10), (20, 20))
    res = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("u.png", img, "image/png")},
        data={
            "registered_by": "  Zoë 日本語 🙂  ",
            "note": "e\u0301\r\nline2",
        },
    )
    assert res.status_code == 201
    rec = res.json()["envelope"]["record"]
    assert rec["registered_by"] == "Zoë 日本語 🙂"
    assert rec["declared_note"] == "é\nline2"

    for bad_str in ("bad\x00val", "bad\u202eval", "bad\u200bval", "bad\tval"):
        r_bad = client.post(
            "/records",
            headers=user_a_headers,
            files={"file": ("b.png", make_png((2, 2, 2)), "image/png")},
            data={"registered_by": bad_str},
        )
        assert r_bad.status_code == 422
        assert bad_str not in r_bad.text


def test_decompression_bomb_and_file_type_tricks(
    client: TestClient,
    user_a_headers: dict[str, str],
    temp_upload_dir: Path,
) -> None:
    """Verify 20000x10000 1-bit PNG returns 415 and HTML/SVG/PDF/GIF/BMP fail."""
    bomb_buf = io.BytesIO()
    Image.new("1", (20000, 10000), color=0).save(bomb_buf, format="PNG")
    res_bomb = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("bomb.png", bomb_buf.getvalue(), "image/png")},
        data={"registered_by": "alice"},
    )
    assert res_bomb.status_code == 415
    assert res_bomb.json()["error"]["code"] == "unsupported_media_type"
    assert list(temp_upload_dir.iterdir()) == []

    for fname, raw in (
        ("photo.png", b"<html><body>hi</body></html>"),
        ("vec.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
        ("doc.pdf", b"%PDF-1.4\n%%EOF"),
    ):
        assert (
            client.post(
                "/records",
                headers=user_a_headers,
                files={"file": (fname, raw, "image/png")},
                data={"registered_by": "alice"},
            ).status_code
            == 415
        )

    for fmt in ("GIF", "BMP"):
        buf = io.BytesIO()
        Image.new("RGB", (16, 16)).save(buf, format=fmt)
        assert (
            client.post(
                "/records",
                headers=user_a_headers,
                files={"file": (f"a.{fmt.lower()}", buf.getvalue(), "image/png")},
                data={"registered_by": "alice"},
            ).status_code
            == 415
        )

    # Polyglot: PNG with appended HTML/JS
    png_buf = io.BytesIO()
    Image.new("RGB", (16, 16), color=(1, 2, 3)).save(png_buf, format="PNG")
    polyglot = png_buf.getvalue() + b"<script>alert('xss')</script>"
    r_poly = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("poly.png", polyglot, "image/png")},
        data={"registered_by": "alice"},
    )
    assert r_poly.status_code == 201
    assert r_poly.headers["content-type"].startswith("application/json")
    assert "<script>" not in r_poly.text


def test_concurrent_duplicate_uploads_race_safety(
    app,
    db_file_path: Path,
    user_a_headers: dict[str, str],
    make_png,
) -> None:
    """Verify 6 concurrent identical uploads yield one 201 and five 409s."""
    img = make_png((50, 60, 70), (24, 24))

    def _upload(_idx: int) -> int:
        with TestClient(app) as thread_client:
            res = thread_client.post(
                "/records",
                headers=user_a_headers,
                files={"file": ("race.png", img, "image/png")},
                data={"registered_by": "alice"},
            )
            return res.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(_upload, range(6)))

    assert statuses.count(201) == 1
    assert statuses.count(409) == 5
    assert all(code < 500 for code in statuses)

    with sqlite3.connect(db_file_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]
    assert count == 1


def test_malformed_requests_oversized_auth_and_forged_xff(
    db_url: str,
    signing_key_path: Path,
    client: TestClient,
    user_a_headers: dict[str, str],
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify malformed requests return 4xx, large headers/bodies fail, and XFF ignored."""
    _ = signing_key_path
    # JSON sent to multipart endpoint
    r1 = client.post("/records", headers=user_a_headers, json={"registered_by": "a"})
    assert 400 <= r1.status_code < 500 and "Traceback" not in r1.text

    # Broken multipart boundary
    r2 = client.post(
        "/records",
        headers={
            **user_a_headers,
            "Content-Type": "multipart/form-data; boundary=missing",
        },
        content=b"--wrong\r\n\r\n",
    )
    assert 400 <= r2.status_code < 500 and "Traceback" not in r2.text

    # Missing Content-Type
    r3 = client.post("/records", headers=user_a_headers, content=b"raw")
    assert 400 <= r3.status_code < 500 and "Traceback" not in r3.text

    # 2000 tiny form fields
    many_fields = [("extra", "1") for _ in range(2000)]
    r4 = client.post("/records", headers=user_a_headers, data=many_fields)
    assert 400 <= r4.status_code < 500 and "Traceback" not in r4.text

    # 10 KB Authorization header -> same 401 body as missing token
    missing_401 = client.get("/auth/me")
    huge_401 = client.get(
        "/auth/me", headers={"Authorization": f"Bearer {'x' * 10240}"}
    )
    assert huge_401.status_code == 401
    assert huge_401.json() == missing_401.json()

    # >1 MiB JSON body to /auth/login -> 413
    r_big_json = client.post(
        "/auth/login",
        headers={"Content-Type": "application/json"},
        content=b'{"email":"a@b.com","password":"' + b"a" * (1024 * 1024) + b'"}',
    )
    assert r_big_json.status_code == 413

    # Forged X-Forwarded-For ignored when trust_forwarded_for is False
    now = 100.0
    strict_limiter = RateLimiter(
        rules={
            "login_ip": (3, 300),
            "login_email_failures": (20, 900),
            "register_ip": (5, 3600),
            "verify_ip": (60, 60),
            "records_user": (60, 3600),
        },
        enabled=True,
        clock=lambda: now,
    )
    with TestClient(create_app(db_url, rate_limiter=strict_limiter)) as rl_client:
        for i in range(3):
            res = rl_client.post(
                "/auth/login",
                headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
                json={"email": "nobody@example.com", "password": "Wrong-Pass-123"},
            )
            assert res.status_code == 401
        res_429 = rl_client.post(
            "/auth/login",
            headers={"X-Forwarded-For": "198.51.100.99"},
            json={"email": "nobody@example.com", "password": "Wrong-Pass-123"},
        )
        assert res_429.status_code == 429

    captured = capsys.readouterr()
    assert "BEGIN PRIVATE KEY" not in captured.out
    assert "BEGIN PRIVATE KEY" not in captured.err
    assert "BEGIN PRIVATE KEY" not in caplog.text
