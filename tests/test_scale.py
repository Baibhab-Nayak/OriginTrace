"""Scale, depth, large-file, and concurrency tests for OriginTrace."""

import os
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from origintrace import audit, service, versions
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def _setup_env(tmp_path: Path, monkeypatch) -> tuple[str, Path]:
    db_file = tmp_path / "scale.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))
    monkeypatch.setenv("DATABASE_URL", db_url)
    return db_url, key_path


@pytest.mark.slow
def test_scale_150_records_pagination_and_verify(tmp_path: Path, monkeypatch) -> None:
    db_url, _ = _setup_env(tmp_path, monkeypatch)
    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app) as client:
        reg = client.post(
            "/auth/register",
            json={"email": "api@example.com", "password": "StrongPassword123!"},
        )
        assert reg.status_code == 201
        tok = client.post(
            "/auth/login",
            json={"email": "api@example.com", "password": "StrongPassword123!"},
        ).json()["access_token"]
        api_uid = client.get(
            "/auth/me", headers={"Authorization": f"Bearer {tok}"}
        ).json()["id"]

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        img_paths: list[Path] = []
        for i in range(150):
            p = tmp_path / f"s_{i}.png"
            Image.new("RGB", (8, 8), color=(i % 256, (i * 3) % 256, 10)).save(
                p, format="PNG"
            )
            service.register_file(session, api_uid, p, "ScaleUser")
            img_paths.append(p)
    engine.dispose()

    with TestClient(app) as client:
        seen_ids: list[str] = []
        for offset in range(0, 150, 20):
            page = client.get(
                f"/me/records?limit=20&offset={offset}",
                headers={"Authorization": f"Bearer {tok}"},
            )
            assert page.status_code == 200
            body = page.json()
            assert body["total"] == 150
            seen_ids.extend(item["record_id"] for item in body["items"])
        assert len(seen_ids) == 150
        assert len(set(seen_ids)) == 150

        for idx in (0, 37, 74, 111, 149):
            with img_paths[idx].open("rb") as fh:
                res = client.post(
                    "/verify",
                    files={"file": ("x.png", fh, "image/png")},
                )
            assert res.status_code == 200
            assert res.json()["outcome"] == "exact_match"


@pytest.mark.slow
def test_depth_100_and_101_rejected(tmp_path: Path, monkeypatch) -> None:
    db_url, _ = _setup_env(tmp_path, monkeypatch)
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    start = time.monotonic()
    with session_scope(factory) as session:
        uid = repository.create_user(session, "depth@example.com", "pw")
        p0 = tmp_path / "d0.png"
        Image.new("RGB", (8, 8), color=(0, 0, 0)).save(p0, format="PNG")
        prev_id = service.register_file(session, uid, p0, "DepthUser")["record_id"]
        for i in range(1, 100):
            pi = tmp_path / f"d{i}.png"
            Image.new("RGB", (8, 8), color=(i % 256, 1, 2)).save(pi, format="PNG")
            prev_id = versions.register_version(
                session, uid, prev_id, pi, "edit", "DepthUser"
            )["record_id"]

        chain = versions.verify_record_chain(session, prev_id)
        assert chain.chain_valid is True
        assert chain.length == 100

        p101 = tmp_path / "d100.png"
        Image.new("RGB", (8, 8), color=(255, 255, 255)).save(p101, format="PNG")
        with pytest.raises(versions.VersionError):
            versions.register_version(
                session, uid, prev_id, p101, "edit", "DepthUser"
            )
    engine.dispose()
    assert (time.monotonic() - start) < 30.0


@pytest.mark.slow
def test_big_file_upload_and_limit(tmp_path: Path, monkeypatch) -> None:
    db_url, _ = _setup_env(tmp_path, monkeypatch)
    big_path = tmp_path / "big.png"
    raw = os.urandom(2800 * 2200 * 3)
    Image.frombytes("RGB", (2800, 2200), raw).save(
        big_path, format="PNG", compress_level=0
    )

    monkeypatch.setenv("MAX_UPLOAD_MB", "20")
    app20 = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app20) as client:
        client.post(
            "/auth/register",
            json={"email": "big@example.com", "password": "StrongPassword123!"},
        )
        tok = client.post(
            "/auth/login",
            json={"email": "big@example.com", "password": "StrongPassword123!"},
        ).json()["access_token"]
        with big_path.open("rb") as fh:
            reg = client.post(
                "/records",
                headers={"Authorization": f"Bearer {tok}"},
                files={"file": ("big.png", fh, "image/png")},
                data={"registered_by": "BigUser"},
            )
        assert reg.status_code == 201
        with big_path.open("rb") as fh:
            ver = client.post(
                "/verify", files={"file": ("big.png", fh, "image/png")}
            )
        assert ver.status_code == 200
        assert ver.json()["outcome"] == "exact_match"

    monkeypatch.setenv("MAX_UPLOAD_MB", "10")
    app10 = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app10) as client:
        tok2 = client.post(
            "/auth/login",
            json={"email": "big@example.com", "password": "StrongPassword123!"},
        ).json()["access_token"]
        with big_path.open("rb") as fh:
            too_big = client.post(
                "/records",
                headers={"Authorization": f"Bearer {tok2}"},
                files={"file": ("big.png", fh, "image/png")},
                data={"registered_by": "BigUser"},
            )
        assert too_big.status_code == 413


@pytest.mark.slow
def test_concurrent_api_registrations_and_audit(tmp_path: Path, monkeypatch) -> None:
    db_url, _ = _setup_env(tmp_path, monkeypatch)
    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "conc@example.com", "password": "StrongPassword123!"},
        )
        tok = client.post(
            "/auth/login",
            json={"email": "conc@example.com", "password": "StrongPassword123!"},
        ).json()["access_token"]

        statuses: list[int] = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def _worker(idx: int) -> None:
            p = tmp_path / f"c_{idx}.png"
            Image.new("RGB", (12, 12), color=(idx * 30, 5, 5)).save(p, format="PNG")
            barrier.wait(timeout=10)
            with p.open("rb") as fh:
                r = client.post(
                    "/records",
                    headers={"Authorization": f"Bearer {tok}"},
                    files={"file": (f"c_{idx}.png", fh, "image/png")},
                    data={"registered_by": f"Conc {idx}"},
                )
            with lock:
                statuses.append(r.status_code)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert statuses == [201] * 8

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        rep = audit.audit_database(session)
        assert rep.ok is True
        assert rep.records_checked == 8
    engine.dispose()
