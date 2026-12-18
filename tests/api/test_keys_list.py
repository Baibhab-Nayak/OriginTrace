"""Tests for GET /keys public key listing endpoint."""

from pathlib import Path

from fastapi.testclient import TestClient

from origintrace import keymanager
from origintrace.api.main import create_app
from origintrace.api.ratelimit import DEFAULT_RULES, RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_list_keys_public_empty_active_rotated_and_rate_limit(
    tmp_path: Path, monkeypatch
) -> None:
    db_file = tmp_path / "keys.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
    with TestClient(app) as client:
        res0 = client.get("/keys")
        assert res0.status_code == 200
        assert res0.json() == {"keys": []}

        openapi = client.get("/openapi.json").json()
        assert "/keys" in openapi["paths"]

    k1_path = tmp_path / "k1.pem"
    write_private_key_file(k1_path, generate_private_key())
    k2_path = tmp_path / "k2.pem"
    write_private_key_file(k2_path, generate_private_key())

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        s1 = keymanager.load_signer(session, key_path=k1_path)
    engine.dispose()

    with TestClient(app) as client:
        res1 = client.get("/keys")
        assert res1.status_code == 200
        items1 = res1.json()["keys"]
        assert len(items1) == 1
        assert set(items1[0].keys()) == {
            "key_id",
            "algorithm",
            "status",
            "created_at",
        }
        assert items1[0]["key_id"] == s1.key_id
        assert items1[0]["status"] == "active"
        assert "PRIVATE" not in res1.text
        assert "BEGIN" not in res1.text

        # Existing GET /keys/{key_id} still works
        single = client.get(f"/keys/{s1.key_id}")
        assert single.status_code == 200
        assert "PUBLIC KEY" in single.json()["public_key_pem"]

    # Rotate key: retire k1 and load k2
    monkeypatch.setenv("SIGNING_KEY_PATH", str(k2_path))
    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as session:
        repository.retire_signing_key(session, s1.key_id)
        s2 = keymanager.load_signer(session, key_path=k2_path)
    engine2.dispose()

    with TestClient(app) as client:
        res2 = client.get("/keys")
        assert res2.status_code == 200
        items2 = res2.json()["keys"]
        assert len(items2) == 2
        statuses = {item["key_id"]: item["status"] for item in items2}
        assert statuses[s2.key_id] == "active"
        assert statuses[s1.key_id] == "retired"

    # Strict rate limiter triggers 429
    strict = RateLimiter(
        enabled=True,
        rules={**DEFAULT_RULES, "verify_ip": (1, 60)},
    )
    limited_app = create_app(db_url, rate_limiter=strict)
    with TestClient(limited_app) as client:
        assert client.get("/keys").status_code == 200
        assert client.get("/keys").status_code == 429
