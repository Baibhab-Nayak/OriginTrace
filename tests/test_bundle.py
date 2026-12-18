"""Tests for src/origintrace/bundle.py and GET /records/{id}/bundle."""

import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from origintrace import bundle, keymanager, service, versions
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.hashing import sha256_bytes
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)

INDEP_CHAIN_SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "examples"
    / "verify_chain_independent.py"
)


def _make_png(path: Path, color: tuple[int, int, int]) -> Path:
    Image.new("RGB", (16, 16), color=color).save(path, format="PNG")
    return path


def test_bundle_deterministic_offline_verify_and_api_ownership(
    tmp_path: Path, monkeypatch
) -> None:
    db_file = tmp_path / "bundle.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    k1 = tmp_path / "k1.pem"
    k2 = tmp_path / "k2.pem"
    write_private_key_file(k1, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(k1))

    img1 = _make_png(tmp_path / "1.png", (10, 0, 0))
    img2 = _make_png(tmp_path / "2.png", (0, 20, 0))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        s1 = keymanager.load_signer(session, key_path=k1)
        uid = repository.create_user(session, "owner@example.com", "hash")
        r1 = service.register_file(session, s1, uid, img1, "Alice")
        keymanager.rotate_signing_key(session, s1.key_id, k2)

    monkeypatch.setenv("SIGNING_KEY_PATH", str(k2))
    with session_scope(factory) as session:
        s2 = keymanager.load_signer(session, key_path=k2)
        r2 = versions.register_version(
            session,
            s2,
            uid,
            r1["record_id"],
            img2,
            "Alice",
            relationship="edit",
        )
        b1 = bundle.build_chain_bundle(session, r2["record_id"])
        b2 = bundle.build_chain_bundle(session, r2["record_id"])
    engine.dispose()

    assert b1 == b2
    assert b"PRIVATE" not in b1

    with zipfile.ZipFile(io.BytesIO(b1), "r") as zf:
        names = zf.namelist()
        assert "VERIFY.txt" in names
        assert "MANIFEST.json" in names
        rec_names = sorted(n for n in names if n.startswith("records/"))
        key_names = sorted(n for n in names if n.startswith("keys/"))
        assert len(rec_names) == 2
        assert len(key_names) == 2
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        for fname, meta in manifest["files"].items():
            raw = zf.read(fname)
            assert meta["size"] == len(raw)
            assert meta["sha256"] == sha256_bytes(raw)

        extract_dir = tmp_path / "extracted"
        zf.extractall(extract_dir)

    cmd = [sys.executable, str(INDEP_CHAIN_SCRIPT)]
    for kn in key_names:
        cmd.extend(["--key", str(extract_dir / kn)])
    for rn in rec_names:
        cmd.append(str(extract_dir / rn))
    assert subprocess.run(cmd, check=False).returncode == 0

    # Alter one record file -> exit 2
    rec0_path = extract_dir / rec_names[0]
    rec0 = json.loads(rec0_path.read_text(encoding="utf-8"))
    rec0["record"]["registered_by"] = "Mallory"
    rec0_path.write_text(json.dumps(rec0), encoding="utf-8")
    assert subprocess.run(cmd, check=False).returncode == 2

    # API ownership: 404 identical for missing vs foreign
    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "other@example.com", "password": "StrongPassword123!"},
        )
        tok = client.post(
            "/auth/login",
            json={"email": "other@example.com", "password": "StrongPassword123!"},
        ).json()["access_token"]
        foreign = client.get(
            f"/records/{r2['record_id']}/bundle",
            headers={"Authorization": f"Bearer {tok}"},
        )
        missing = client.get(
            "/records/00000000-0000-4000-8000-000000000000/bundle",
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert foreign.status_code == 404
        assert missing.status_code == 404
        assert foreign.json() == missing.json()
