"""Tests for public verification endpoints and /keys/{key_id}."""

import copy
import io
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from origintrace import keymanager
from origintrace.api import verification
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.api.settings import get_settings
from origintrace.core.signing import (
    key_id_for_public_key,
    load_public_key_pem,
)
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_public_verify_and_verify_hash_outcomes(
    client: TestClient,
    db_file_path: Path,
    user_a_headers: dict[str, str],
    make_png,
) -> None:
    """Verify /verify and /verify/hash across exact_match, no_match, and bad inputs."""
    img1 = make_png((10, 20, 30), (24, 24))
    reg = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("orig.png", img1, "image/png")},
        data={"registered_by": "alice"},
    ).json()
    fhash = reg["file_sha256"]

    # Public /verify with untouched file (no auth)
    res = client.post(
        "/verify", files={"file": ("check.png", img1, "image/png")}
    )
    assert res.status_code == 200
    body = res.json()
    assert set(body.keys()) == {
        "outcome",
        "file_sha256",
        "matches",
        "messages",
        "limitations",
    }
    assert body["outcome"] == "exact_match"
    assert body["limitations"] == verification.LIMITATIONS
    assert "does not confirm" in " ".join(body["messages"]).lower()
    assert body["matches"][0]["registered_by"] == "alice"
    assert body["matches"][0]["key_status"] == "active"
    assert body["matches"][0]["history"]["chain_valid"] is True
    json.dumps(body, allow_nan=False)

    # 1-byte changed & never-registered text file -> no_match (not 415)
    res_mod = client.post(
        "/verify", files={"file": ("mod.png", img1 + b"\x00", "image/png")}
    )
    assert res_mod.status_code == 200
    assert res_mod.json()["outcome"] == "no_match"
    assert res_mod.json()["matches"] == []

    secret_marker = b"DISTINCTIVE_UNSTORED_TEXT_MARKER_999"
    res_txt = client.post(
        "/verify", files={"file": ("notes.txt", secret_marker, "text/plain")}
    )
    assert res_txt.status_code == 200
    assert res_txt.json()["outcome"] == "no_match"
    assert secret_marker not in db_file_path.read_bytes()

    # Empty upload -> 422
    assert (
        client.post(
            "/verify", files={"file": ("empty.png", b"", "image/png")}
        ).status_code
        == 422
    )

    # /verify/hash exact_match & uppercase & validation
    res_hash = client.post(
        "/verify/hash", json={"file_sha256": fhash.upper()}
    )
    assert res_hash.status_code == 200
    assert res_hash.json()["outcome"] == "exact_match"
    assert res_hash.json()["matches"] == body["matches"]

    for bad_payload in (
        {"file_sha256": "abc"},
        {"file_sha256": ""},
        {"file_sha256": "a" * 63},
        {"file_sha256": "z" * 64},
        {},
        {"file_sha256": fhash, "extra": 1},
        [fhash],
    ):
        assert (
            client.post("/verify/hash", json=bad_payload).status_code == 422
        )

    # One verification_logs row per /verify and /verify/hash call (4 calls above)
    with sqlite3.connect(db_file_path) as conn:
        logs = conn.execute(
            "SELECT submitted_sha256, outcome FROM verification_logs"
        ).fetchall()
    assert len(logs) == 4
    assert all(len(r[0]) == 64 for r in logs)


def test_verify_tamper_rotation_hide_mode_and_persistence(
    db_url: str,
    db_file_path: Path,
    signing_key_path: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    make_png,
) -> None:
    """Verify tampering, V1-tampered V3 history, rotation, hide mode, and persistence."""
    _ = signing_key_path
    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    img1 = make_png((1, 2, 3), (20, 20))
    img2 = make_png((4, 5, 6), (22, 22))
    img3 = make_png((7, 8, 9), (24, 24))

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

        r1 = client.post(
            "/records",
            headers=hdrs,
            files={"file": ("v1.png", img1, "image/png")},
            data={"registered_by": "alice"},
        ).json()
        r2 = client.post(
            f"/records/{r1['record_id']}/versions",
            headers=hdrs,
            files={"file": ("v2.png", img2, "image/png")},
            data={"registered_by": "bob", "relationship": "edit"},
        ).json()
        r3 = client.post(
            f"/records/{r2['record_id']}/versions",
            headers=hdrs,
            files={"file": ("v3.png", img3, "image/png")},
            data={"registered_by": "carol", "relationship": "crop"},
        ).json()

    # Hide registrant mode
    monkeypatch.setenv("ORIGINTRACE_PUBLIC_REGISTRANT", "hide")
    with TestClient(
        create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    ) as hide_client:
        res_hide = hide_client.post(
            "/verify", files={"file": ("v3.png", img3, "image/png")}
        ).json()
        assert res_hide["matches"][0]["registered_by"] is None
        assert all(
            lnk["registered_by"] is None
            for lnk in res_hide["matches"][0]["history"]["links"]
        )

    monkeypatch.setenv("ORIGINTRACE_PUBLIC_REGISTRANT", "invalid")
    with pytest.raises(ValueError):
        get_settings(db_url)
    monkeypatch.delenv("ORIGINTRACE_PUBLIC_REGISTRANT", raising=False)

    # Rotate key -> old record verifies with key_status "retired"
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as s:
        keymanager.rotate_signing_key(
            s, r1["key_id"], tmp_path / "rotated.pem"
        )
    engine.dispose()

    with TestClient(
        create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    ) as rot_client:
        res_rot = rot_client.post(
            "/verify", files={"file": ("v1.png", img1, "image/png")}
        ).json()
        assert res_rot["outcome"] == "exact_match"
        assert res_rot["matches"][0]["key_status"] == "retired"
        assert any(
            "retired" in m.lower()
            for m in res_rot["matches"][0]["result"]["messages"]
        )

    # Tamper V1 -> V3 still exact_match, chain_valid False; V1 itself insufficient
    with sqlite3.connect(db_file_path) as conn:
        tamp = dict(r1["envelope"]["record"])
        tamp["registered_by"] = "mallory"
        conn.execute(
            "UPDATE records SET record_json = ? WHERE record_id = ?",
            (json.dumps(tamp), r1["record_id"]),
        )
        conn.commit()

    with TestClient(
        create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    ) as tamp_client:
        res_v3 = tamp_client.post(
            "/verify", files={"file": ("v3.png", img3, "image/png")}
        ).json()
        assert res_v3["outcome"] == "exact_match"
        assert res_v3["matches"][0]["result"]["chain_valid"] is False
        assert any("version history" in m.lower() for m in res_v3["messages"])

        res_v1 = tamp_client.post(
            "/verify", files={"file": ("v1.png", img1, "image/png")}
        ).json()
        assert res_v1["outcome"] == "insufficient_provenance"
        assert res_v1["matches"][0]["registered_by"] is None
        _ = r3


def test_verify_record_keys_gps_and_openapi(
    client: TestClient,
    db_file_path: Path,
    user_a_headers: dict[str, str],
    make_png,
) -> None:
    """Verify POST /verify/record, GET /keys/{key_id}, GPS privacy, and OpenAPI."""
    img = make_png((10, 20, 30), (20, 20))
    reg = client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("img.png", img, "image/png")},
        data={"registered_by": "alice"},
    ).json()
    env = reg["envelope"]
    kid = reg["key_id"]

    with sqlite3.connect(db_file_path) as conn:
        logs_before = conn.execute(
            "SELECT COUNT(*) FROM verification_logs"
        ).fetchone()[0]

    # /verify/record exact_match
    vr_ok = client.post(
        "/verify/record",
        files={"file": ("img.png", img, "image/png")},
        data={"record": json.dumps(env)},
    )
    assert vr_ok.status_code == 200
    assert vr_ok.json()["outcome"] == "exact_match"
    assert vr_ok.json()["key_status"] == "active"
    assert "history was not checked" in " ".join(vr_ok.json()["messages"]).lower()

    # Changed file -> no_match
    vr_mod = client.post(
        "/verify/record",
        files={"file": ("img.png", img + b"\x00", "image/png")},
        data={"record": json.dumps(env)},
    )
    assert vr_mod.json()["outcome"] == "no_match"

    # Tampered record -> insufficient_provenance
    tamp_env = copy.deepcopy(env)
    tamp_env["record"]["registered_by"] = "mallory"
    assert (
        client.post(
            "/verify/record",
            files={"file": ("img.png", img, "image/png")},
            data={"record": json.dumps(tamp_env)},
        ).json()["outcome"]
        == "insufficient_provenance"
    )

    # Unknown public_key_id -> insufficient_provenance
    unk_env = copy.deepcopy(env)
    unk_env["public_key_id"] = "0000000000000000"
    assert (
        client.post(
            "/verify/record",
            files={"file": ("img.png", img, "image/png")},
            data={"record": json.dumps(unk_env)},
        ).json()["outcome"]
        == "insufficient_provenance"
    )

    # Invalid /verify/record payloads -> 422
    for bad_rec in ("{bad", "[1, 2]", " " * (1024 * 1024 + 1)):
        assert (
            client.post(
                "/verify/record",
                files={"file": ("img.png", img, "image/png")},
                data={"record": bad_rec},
            ).status_code
            == 422
        )
    assert (
        client.post(
            "/verify/record",
            files={"file": ("img.png", img, "image/png")},
        ).status_code
        == 422
    )

    # /verify/record writes ZERO verification_logs rows
    with sqlite3.connect(db_file_path) as conn:
        logs_after = conn.execute(
            "SELECT COUNT(*) FROM verification_logs"
        ).fetchone()[0]
    assert logs_after == logs_before

    # GET /keys/{key_id}
    key_res = client.get(f"/keys/{kid}")
    assert key_res.status_code == 200
    kdata = key_res.json()
    assert set(kdata.keys()) == {
        "key_id",
        "algorithm",
        "status",
        "public_key_pem",
        "created_at",
    }
    assert kdata["algorithm"] == "Ed25519"
    assert "PRIVATE" not in kdata["public_key_pem"]
    loaded_pub = load_public_key_pem(kdata["public_key_pem"].encode("utf-8"))
    assert key_id_for_public_key(loaded_pub) == kid

    r404 = client.get("/keys/0000000000000000")
    assert r404.status_code == 404
    for bad_kid in (kid.upper(), "0" * 15, "../etc"):
        assert client.get(f"/keys/{bad_kid}").status_code == 404

    # GPS privacy on public verify
    gps_buf = io.BytesIO()
    exif = Image.Exif()
    exif[0x010F] = "Cam"
    exif[0x8825] = {1: "N", 2: (12.0, 34.0, 56.0), 3: "E", 4: (78.0, 9.0, 10.0)}
    Image.new("RGB", (20, 20)).save(gps_buf, format="JPEG", exif=exif)
    client.post(
        "/records",
        headers=user_a_headers,
        files={"file": ("gps.jpg", gps_buf.getvalue(), "image/jpeg")},
        data={"registered_by": "alice"},
    )
    pub_gps = client.post(
        "/verify",
        files={"file": ("gps.jpg", gps_buf.getvalue(), "image/jpeg")},
    )
    for coord in ("12.0", "34.0", "56.0", "78.0"):
        assert coord not in pub_gps.text

    paths = set(client.get("/openapi.json").json()["paths"].keys())
    assert {
        "/verify",
        "/verify/hash",
        "/verify/record",
        "/keys/{key_id}",
    }.issubset(paths)
