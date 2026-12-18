"""Tests for authenticated record registration, versioning, and listing APIs."""

import io
import json
import sqlite3
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from origintrace import keymanager
from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    load_private_key_pem,
    write_private_key_file,
)
from origintrace.core.verify import OUTCOME_EXACT_MATCH, verify_hash_against_envelope
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter


def test_records_endpoints_require_auth(client: TestClient) -> None:
    """Verify all record endpoints return 401 without valid Bearer auth."""
    rid = str(uuid.uuid4())
    for method, path in (
        ("POST", "/records"),
        ("POST", f"/records/{rid}/versions"),
        ("GET", f"/records/{rid}"),
        ("GET", f"/records/{rid}/history"),
        ("GET", "/me/records"),
    ):
        res = client.request(method, path)
        assert res.status_code == 401
        assert res.json()["error"]["code"] == "unauthorized"

        bad = client.request(
            method, path, headers={"Authorization": "Bearer invalid-token"}
        )
        assert bad.status_code == 401
        assert bad.json() == res.json()


def test_register_get_download_and_ignore_client_filename(
    client: TestClient,
    user_a_headers: dict[str, str],
    signing_key_path: Path,
    temp_upload_dir: Path,
    make_png,
) -> None:
    """Verify POST /records, GET /records/{id}, download header, and filename safety."""
    png_bytes = make_png((10, 20, 30), (32, 32))
    res = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("evil.exe", png_bytes, "text/plain")},
        data={"registered_by": "alice", "note": "camera original"},
    )
    assert res.status_code == 201
    assert list(temp_upload_dir.iterdir()) == []

    body = res.json()
    assert set(body.keys()) == {"record_id", "file_sha256", "key_id", "envelope"}
    assert "evil.exe" not in res.text

    pub_key = load_private_key_pem(signing_key_path.read_bytes()).public_key()
    v_res = verify_hash_against_envelope(
        body["file_sha256"], body["envelope"], pub_key
    )
    assert v_res.outcome == OUTCOME_EXACT_MATCH

    rec_id = body["record_id"]
    fetched = client.get(f"/records/{rec_id}", headers=user_a_headers)
    assert fetched.status_code == 200
    assert fetched.json() == body["envelope"]

    dl = client.get(
        f"/records/{rec_id}?download=true", headers=user_a_headers
    )
    assert dl.status_code == 200
    assert (
        dl.headers["Content-Disposition"]
        == f'attachment; filename="{rec_id}.origintrace.json"'
    )


def test_register_rejections_and_size_limits(
    db_url: str,
    signing_key_path: Path,
    temp_upload_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_png,
) -> None:
    """Verify 415/422/413 rejections, chunked limit, and temp dir cleanup."""
    _ = signing_key_path
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "u@ex.com", "password": "Strong-Pass-123"},
        )
        tok = client.post(
            "/auth/login",
            json={"email": "u@ex.com", "password": "Strong-Pass-123"},
        ).json()["access_token"]
        hdrs = {"Authorization": f"Bearer {tok}"}

        # Text file disguised as PNG -> 415
        r_txt = client.post(
            "/records",
            headers=hdrs,
            files={"file": ("photo.png", b"not an image", "image/png")},
            data={"registered_by": "alice"},
        )
        assert r_txt.status_code == 415

        # GIF and BMP -> 415
        for fmt in ("GIF", "BMP"):
            buf = io.BytesIO()
            Image.new("RGB", (16, 16)).save(buf, format=fmt)
            r_fmt = client.post(
                "/records",
                headers=hdrs,
                files={"file": (f"x.{fmt.lower()}", buf.getvalue(), "image/gif")},
                data={"registered_by": "alice"},
            )
            assert r_fmt.status_code == 415

        # Empty upload -> 422
        assert (
            client.post(
                "/records",
                headers=hdrs,
                files={"file": ("empty.png", b"", "image/png")},
                data={"registered_by": "alice"},
            ).status_code
            == 422
        )

        # Missing file -> 422
        assert (
            client.post(
                "/records", headers=hdrs, data={"registered_by": "alice"}
            ).status_code
            == 422
        )

        # Bad registered_by / note -> 422
        valid_png = make_png((1, 2, 3), (16, 16))
        for bad_by in ("", "   ", "a" * 201):
            assert (
                client.post(
                    "/records",
                    headers=hdrs,
                    files={"file": ("ok.png", valid_png, "image/png")},
                    data={"registered_by": bad_by},
                ).status_code
                == 422
            )
        assert (
            client.post(
                "/records",
                headers=hdrs,
                files={"file": ("ok.png", valid_png, "image/png")},
                data={"registered_by": "alice", "note": "n" * 501},
            ).status_code
            == 422
        )

        # Oversized 1.5 MiB upload -> 413
        big_bytes = b"\x00" * (1536 * 1024)
        r_big = client.post(
            "/records",
            headers=hdrs,
            files={"file": ("big.png", big_bytes, "image/png")},
            data={"registered_by": "alice"},
        )
        assert r_big.status_code == 413
        assert r_big.json()["error"]["code"] == "payload_too_large"
        assert list(temp_upload_dir.iterdir()) == []

        # Chunked upload over limit -> 413
        def _gen():
            for _ in range(12):
                yield b"x" * (128 * 1024)

        r_chunked = client.post(
            "/records",
            headers={**hdrs, "Content-Type": "multipart/form-data; boundary=xyz"},
            content=_gen(),
        )
        assert r_chunked.status_code == 413

        assert client.get("/me/records", headers=hdrs).json()["total"] == 0
        assert list(temp_upload_dir.iterdir()) == []


def test_duplicates_versions_ownership_tamper_and_pagination(
    client: TestClient,
    db_file_path: Path,
    user_a_headers: dict[str, str],
    user_b_headers: dict[str, str],
    make_png,
) -> None:
    """Verify duplicates, version chains, ownership 404s, tampering, and listing."""
    img1 = make_png((1, 1, 1), (20, 20))
    img2 = make_png((2, 2, 2), (22, 22))
    img3 = make_png((3, 3, 3), (24, 24))

    r1 = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("v1.png", img1, "image/png")},
        data={"registered_by": "alice"},
    )
    assert r1.status_code == 201
    id1 = r1.json()["record_id"]

    # Duplicate by same user -> 409; same file by user B -> 201
    assert (
        client.post(
            "/records",
            headers=user_a_headers,
            files={"file": ("v1.png", img1, "image/png")},
            data={"registered_by": "alice"},
        ).status_code
        == 409
    )
    assert (
        client.post(
            "/records",
            headers=user_b_headers,
            files={"file": ("v1.png", img1, "image/png")},
            data={"registered_by": "bob"},
        ).status_code
        == 201
    )

    # Versions V2 and V3
    r2 = client.post(
        f"/records/{id1}/versions",
        headers=user_a_headers,
        files={"file": ("v2.png", img2, "image/png")},
        data={"registered_by": "alice", "relationship": "edit"},
    )
    assert r2.status_code == 201
    assert set(r2.json().keys()) == {
        "record_id",
        "file_sha256",
        "key_id",
        "parent_record_id",
        "relationship",
        "envelope",
    }
    id2 = r2.json()["record_id"]

    r3 = client.post(
        f"/records/{id2}/versions",
        headers=user_a_headers,
        files={"file": ("v3.png", img3, "image/png")},
        data={"registered_by": "alice", "relationship": "crop"},
    )
    assert r3.status_code == 201
    id3 = r3.json()["record_id"]

    hist = client.get(f"/records/{id3}/history", headers=user_a_headers)
    assert hist.status_code == 200
    assert hist.json()["chain_valid"] is True
    assert hist.json()["length"] == 3
    assert [lnk["relationship"] for lnk in hist.json()["links"]] == [
        "original",
        "edit",
        "crop",
    ]

    # Bad relationships -> 422; byte-identical version -> 409
    for bad_rel in ("original", "bogus", ""):
        assert (
            client.post(
                f"/records/{id3}/versions",
                headers=user_a_headers,
                files={"file": ("x.png", make_png((9, 9, 9)), "image/png")},
                data={"registered_by": "alice", "relationship": bad_rel},
            ).status_code
            == 422
        )
    assert (
        client.post(
            f"/records/{id3}/versions",
            headers=user_a_headers,
            files={"file": ("v3_dup.png", img3, "image/png")},
            data={"registered_by": "alice", "relationship": "other"},
        ).status_code
        == 409
    )

    # Ownership: B gets identical 404 for A's record and random UUID and non-UUID
    rand_id = str(uuid.uuid4())
    for url in (
        f"/records/{id1}",
        f"/records/{id1}?download=true",
        f"/records/{id1}/history",
    ):
        res_other = client.get(url, headers=user_b_headers)
        res_rand = client.get(
            url.replace(id1, rand_id), headers=user_b_headers
        )
        res_non_uuid = client.get(
            url.replace(id1, "not-a-uuid"), headers=user_b_headers
        )
        assert res_other.status_code == 404
        assert res_other.json() == res_rand.json() == res_non_uuid.json()

    assert (
        client.post(
            f"/records/{id1}/versions",
            headers=user_b_headers,
            files={"file": ("b.png", make_png((7, 7, 7)), "image/png")},
            data={"registered_by": "bob", "relationship": "edit"},
        ).status_code
        == 404
    )

    # /me/records pagination & summary shape
    me_recs = client.get("/me/records", headers=user_a_headers).json()
    assert me_recs["total"] == 3
    assert [it["record_id"] for it in me_recs["items"]] == [id3, id2, id1]
    for it in me_recs["items"]:
        assert set(it.keys()) == {
            "record_id",
            "file_sha256",
            "relationship",
            "registered_by",
            "registered_at",
            "parent_record_id",
            "mime_type",
            "created_at",
        }
        assert "signature" not in it
        assert "metadata" not in it

    page = client.get(
        "/me/records?limit=1&offset=1", headers=user_a_headers
    ).json()
    assert len(page["items"]) == 1
    assert page["items"][0]["record_id"] == id2

    for bad_q in ("limit=0", "limit=101", "offset=-1"):
        assert (
            client.get(
                f"/me/records?{bad_q}", headers=user_a_headers
            ).status_code
            == 422
        )

    # Tamper V1 in sqlite3 -> extending V3 returns 409
    with sqlite3.connect(db_file_path) as conn:
        tamp = dict(r1.json()["envelope"]["record"])
        tamp["registered_by"] = "mallory"
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(tamp), id1),
        )
        conn.commit()

    assert (
        client.post(
            f"/records/{id3}/versions",
            headers=user_a_headers,
            files={"file": ("v4.png", make_png((8, 8, 8)), "image/png")},
            data={"registered_by": "alice", "relationship": "edit"},
        ).status_code
        == 409
    )


def test_gps_privacy_signer_unavailable_rotation_and_persistence(
    db_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    make_png,
) -> None:
    """Verify GPS privacy, 503 signer handling, rotation, persistence, and secrets."""
    missing_key = tmp_path / "missing.pem"
    new_key_path = tmp_path / "rotated.pem"
    monkeypatch.setenv("SIGNING_KEY_PATH", str(missing_key))

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "u@ex.com", "password": "Strong-Pass-123"},
        )
        tok = client.post(
            "/auth/login",
            json={"email": "u@ex.com", "password": "Strong-Pass-123"},
        ).json()["access_token"]
        hdrs = {"Authorization": f"Bearer {tok}"}

        r503 = client.post(
            "/records",
            headers=hdrs,
            files={"file": ("a.png", make_png((1, 2, 3)), "image/png")},
            data={"registered_by": "alice"},
        )
        assert r503.status_code == 503
        assert r503.json()["error"]["code"] == "signing_unavailable"
        assert str(tmp_path) not in r503.text

        # Create the key file -> next request succeeds without restarting app
        write_private_key_file(missing_key, generate_private_key())
        gps_buf = io.BytesIO()
        exif = Image.Exif()
        exif[0x010F] = "Cam"
        exif[0x8825] = {
            1: "N",
            2: (12.0, 34.0, 56.0),
            3: "E",
            4: (78.0, 9.0, 10.0),
        }
        Image.new("RGB", (20, 20)).save(gps_buf, format="JPEG", exif=exif)
        r_gps = client.post(
            "/records",
            headers=hdrs,
            files={"file": ("gps.jpg", gps_buf.getvalue(), "image/jpeg")},
            data={"registered_by": "alice"},
        )
        assert r_gps.status_code == 201
        for coord in ("12.0", "34.0", "56.0", "78.0"):
            assert coord not in r_gps.text
        kid1 = r_gps.json()["key_id"]
        rec_id = r_gps.json()["record_id"]

        # Rotate key in DB -> next POST returns 503 and clears cached signer
        engine = create_db_engine(db_url)
        factory = make_session_factory(engine)
        with session_scope(factory) as s:
            kid2 = keymanager.rotate_signing_key(s, kid1, new_key_path)
        engine.dispose()

        assert (
            client.post(
                "/records",
                headers=hdrs,
                files={"file": ("b.png", make_png((4, 5, 6)), "image/png")},
                data={"registered_by": "alice"},
            ).status_code
            == 503
        )

        # Point SIGNING_KEY_PATH to new key -> succeeds with kid2
        monkeypatch.setenv("SIGNING_KEY_PATH", str(new_key_path))
        r_new = client.post(
            "/records",
            headers=hdrs,
            files={"file": ("b.png", make_png((4, 5, 6)), "image/png")},
            data={"registered_by": "alice"},
        )
        assert r_new.status_code == 201
        assert r_new.json()["key_id"] == kid2

    # Persistence in a brand-new app on same DB
    with TestClient(
        create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    ) as client2:
        got = client2.get(f"/records/{rec_id}", headers=hdrs)
        assert got.status_code == 200
        assert got.json() == r_gps.json()["envelope"]

    # OpenAPI check
    with TestClient(app) as client3:
        paths = set(client3.get("/openapi.json").json()["paths"].keys())
        assert {
            "/records",
            "/records/{record_id}/versions",
            "/records/{record_id}",
            "/records/{record_id}/history",
            "/me/records",
        }.issubset(paths)

    captured = capsys.readouterr()
    assert "BEGIN PRIVATE KEY" not in captured.out
    assert "BEGIN PRIVATE KEY" not in captured.err
    assert tok not in caplog.text
