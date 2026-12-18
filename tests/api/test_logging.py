"""Tests for src/origintrace/api/logging_setup.py."""

import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.logging_setup import configure_logging
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate


def test_configure_logging_idempotent_and_validation() -> None:
    logger = logging.getLogger("origintrace")
    old_handlers = list(logger.handlers)
    try:
        logger.handlers.clear()
        configure_logging("INFO")
        configure_logging("DEBUG")
        assert len(logger.handlers) == 1
        assert logging.getLogger().handlers == [] or all(
            not getattr(h, "_origintrace_json_handler", False)
            for h in logging.getLogger().handlers
        )
        with pytest.raises(ValueError):
            configure_logging("VERBOSE")
    finally:
        logger.handlers[:] = old_handlers


def test_access_logging_request_id_and_secret_safety(
    tmp_path: Path, monkeypatch, caplog
) -> None:
    db_file = tmp_path / "log.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

    @app.get("/_boom_test")
    def _boom():
        raise RuntimeError("SENSITIVE_EXCEPTION_DETAIL")

    img_path = tmp_path / "t.png"
    Image.new("RGB", (16, 16), color=(5, 6, 7)).save(img_path, format="PNG")

    with caplog.at_level(logging.INFO, logger="origintrace.access"):
        with TestClient(app, raise_server_exceptions=False) as client:
            r1 = client.get(
                "/health?secret=hunter2-token",
                headers={
                    "X-Request-ID": "valid-req-id-1234",
                    "Authorization": "Bearer supersecrettokenvalue",
                },
            )
            assert r1.status_code == 200
            assert r1.headers["X-Request-ID"] == "valid-req-id-1234"

            r2 = client.get("/missing", headers={"X-Request-ID": "bad id!"})
            assert r2.status_code == 404
            assert r2.headers["X-Request-ID"] != "bad id!"

            r3 = client.post(
                "/auth/register",
                json={"email": "u@example.com", "password": "MySecretPassword123!"},
            )
            assert r3.status_code == 201
            login = client.post(
                "/auth/login",
                json={"email": "u@example.com", "password": "MySecretPassword123!"},
            )
            tok = login.json()["access_token"]
            with img_path.open("rb") as fh:
                client.post(
                    "/records",
                    headers={"Authorization": f"Bearer {tok}"},
                    files={"file": ("t.png", fh, "image/png")},
                    data={"registered_by": "Tester"},
                )

            r500 = client.get("/_boom_test")
            assert r500.status_code == 500
            assert "X-Request-ID" in r500.headers

    access_records = [
        rec for rec in caplog.records if rec.name == "origintrace.access"
    ]
    assert len(access_records) >= 5
    for rec in access_records:
        for field in ("method", "path", "status", "duration_ms", "request_id"):
            assert hasattr(rec, field)

    all_text = "\n".join(caplog.messages) + "\n" + json.dumps(
        [getattr(r, "__dict__", {}) for r in access_records], default=str
    )
    assert "hunter2" not in all_text
    assert "supersecrettokenvalue" not in all_text
    assert "MySecretPassword123!" not in all_text
    assert "BEGIN PRIVATE KEY" not in all_text
    assert "SENSITIVE_EXCEPTION_DETAIL" not in all_text
    assert tok not in all_text
