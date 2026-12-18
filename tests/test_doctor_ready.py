"""Tests for GET /health/ready and `origintrace doctor`."""

import json
from pathlib import Path

from alembic import command
from fastapi.testclient import TestClient

from origintrace import cli
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.hashing import sha256_file
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate


def test_health_ready_200_and_503_cases(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "ready.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    key_path = tmp_path / "signing.pem"
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

    # Missing signing key -> 503 with no reason details
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        r503 = client.get("/health/ready")
        assert r503.status_code == 503
        assert r503.json() == {"status": "not_ready"}

    # Healthy -> 200
    write_private_key_file(key_path, generate_private_key())
    with TestClient(app) as client:
        r200 = client.get("/health/ready")
        assert r200.status_code == 200
        assert r200.json() == {"status": "ready"}

    # Behind head -> 503
    command.downgrade(migrate.get_alembic_config(db_url), "0001")
    from fastapi import Request as _Req
    from starlette.datastructures import Headers as _Headers

    from origintrace.api.routes_health import readiness_check
    from origintrace.db.session import (
        create_db_engine,
        make_session_factory,
        session_scope,
    )

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/health/ready",
        "headers": _Headers().raw,
        "app": app,
    }
    eng = create_db_engine(db_url)
    fac = make_session_factory(eng)
    with session_scope(fac) as session:
        resp = readiness_check(_Req(scope), session=session)
    eng.dispose()
    assert resp.status_code == 503
    assert json.loads(resp.body.decode("utf-8")) == {"status": "not_ready"}


def test_doctor_checks_read_only_and_no_secrets(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    db_file = tmp_path / "doc.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())

    fe_dir = tmp_path / "dist"
    fe_dir.mkdir()
    (fe_dir / "index.html").write_text("<html></html>", encoding="utf-8")

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))
    monkeypatch.setenv("ORIGINTRACE_FRONTEND_DIR", str(fe_dir))
    monkeypatch.setenv("ORIGINTRACE_ENV", "production")
    monkeypatch.setenv("ORIGINTRACE_ENABLE_DOCS", "true")
    monkeypatch.setenv("ORIGINTRACE_HSTS", "false")
    monkeypatch.setenv("ORIGINTRACE_TRUST_FORWARDED_FOR", "true")

    before_sha = sha256_file(db_file)
    rc = cli.main(["doctor"])
    out = capsys.readouterr().out
    assert rc == 0
    assert sha256_file(db_file) == before_sha
    assert db_url not in out
    assert "PRIVATE KEY" not in out
    assert "PASS python_version:" in out
    assert "PASS database:" in out
    assert "PASS signing_key:" in out
    assert "WARN production_settings:" in out

    # JSON output & FAIL on invalid MAX_UPLOAD_MB and missing frontend index.html
    monkeypatch.setenv("MAX_UPLOAD_MB", "999")
    monkeypatch.setenv("ORIGINTRACE_FRONTEND_DIR", str(tmp_path / "missing_dist"))
    rc_fail = cli.main(["doctor", "--json"])
    assert rc_fail == 2
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is False
    statuses = {c["name"]: c["status"] for c in parsed["checks"]}
    assert statuses["config"] == "FAIL"
    assert statuses["frontend_dir"] == "FAIL"
