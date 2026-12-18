"""Full end-to-end verification across API, CLI, and independent verifier."""

import copy
import json
import subprocess
import sys
from pathlib import Path

from fastapi.testclient import TestClient

from origintrace import keymanager
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)

INDEPENDENT_SCRIPT = (
    Path(__file__).resolve().parent.parent.parent
    / "docs"
    / "examples"
    / "verify_independent.py"
)


def test_full_end_to_end_api_cli_and_independent_verifier(
    db_url: str,
    signing_key_path: Path,
    tmp_path: Path,
    make_png,
) -> None:
    """Verify API, CLI, independent script, restart, and key rotation agree."""
    _ = signing_key_path
    img1 = make_png((10, 20, 30), (32, 32))
    img2 = make_png((40, 50, 60), (24, 24))
    img3 = make_png((70, 80, 90), (16, 16))

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "e2e@example.com", "password": "Strong-Pass-123"},
        )
        tok = client.post(
            "/auth/login",
            json={"email": "e2e@example.com", "password": "Strong-Pass-123"},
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
            data={"registered_by": "alice", "relationship": "edit"},
        ).json()
        r3 = client.post(
            f"/records/{r2['record_id']}/versions",
            headers=hdrs,
            files={"file": ("v3.png", img3, "image/png")},
            data={"registered_by": "alice", "relationship": "crop"},
        ).json()

        pub_res = client.post(
            "/verify", files={"file": ("v3.png", img3, "image/png")}
        ).json()
        assert pub_res["outcome"] == "exact_match"
        assert pub_res["matches"][0]["history"]["chain_valid"] is True
        assert pub_res["matches"][0]["history"]["length"] == 3

        key_data = client.get(f"/keys/{r3['key_id']}").json()

    img_file = tmp_path / "v3.png"
    img_file.write_bytes(img3)
    rec_file = tmp_path / "v3.origintrace.json"
    rec_file.write_text(json.dumps(r3["envelope"], indent=2), encoding="utf-8")
    pub_file = tmp_path / "server.pub.pem"
    pub_file.write_text(key_data["public_key_pem"], encoding="utf-8")

    # Independent verifier: exact_match (exit 0)
    ind_ok = subprocess.run(
        [
            sys.executable,
            str(INDEPENDENT_SCRIPT),
            str(img_file),
            str(rec_file),
            str(pub_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ind_ok.returncode == 0
    assert "RESULT: exact_match" in ind_ok.stdout

    # CLI verifier: EXACT MATCH (exit 0)
    cli_ok = subprocess.run(
        [
            sys.executable,
            "-m",
            "origintrace",
            "verify",
            str(img_file),
            str(rec_file),
            "--public-key",
            str(pub_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_ok.returncode == 0
    assert "EXACT MATCH" in cli_ok.stdout

    # 1-byte changed copy -> exit 1 in both
    changed_file = tmp_path / "v3_changed.png"
    changed_file.write_bytes(img3 + b"\x00")
    ind_mod = subprocess.run(
        [
            sys.executable,
            str(INDEPENDENT_SCRIPT),
            str(changed_file),
            str(rec_file),
            str(pub_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    cli_mod = subprocess.run(
        [
            sys.executable,
            "-m",
            "origintrace",
            "verify",
            str(changed_file),
            str(rec_file),
            "--public-key",
            str(pub_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ind_mod.returncode == 1 and "no_match" in ind_mod.stdout
    assert cli_mod.returncode == 1 and "NO MATCH" in cli_mod.stdout

    # Tampered envelope -> exit 2 in both
    tamp_env = copy.deepcopy(r3["envelope"])
    tamp_env["record"]["registered_by"] = "mallory"
    tamp_file = tmp_path / "tampered.origintrace.json"
    tamp_file.write_text(json.dumps(tamp_env, indent=2), encoding="utf-8")

    ind_tamp = subprocess.run(
        [
            sys.executable,
            str(INDEPENDENT_SCRIPT),
            str(img_file),
            str(tamp_file),
            str(pub_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    cli_tamp = subprocess.run(
        [
            sys.executable,
            "-m",
            "origintrace",
            "verify",
            str(img_file),
            str(tamp_file),
            "--public-key",
            str(pub_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ind_tamp.returncode == 2
    assert cli_tamp.returncode == 2

    # Server restart (new app on same DB)
    with TestClient(
        create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    ) as client2:
        assert (
            client2.post(
                "/verify", files={"file": ("v3.png", img3, "image/png")}
            ).json()["outcome"]
            == "exact_match"
        )

    # Key rotation -> old file still exact_match with key_status retired
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as s:
        keymanager.rotate_signing_key(
            s, r3["key_id"], tmp_path / "rotated.pem"
        )
    engine.dispose()

    with TestClient(
        create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    ) as client3:
        res_rot = client3.post(
            "/verify", files={"file": ("v3.png", img3, "image/png")}
        ).json()
        assert res_rot["outcome"] == "exact_match"
        assert res_rot["matches"][0]["key_status"] == "retired"
