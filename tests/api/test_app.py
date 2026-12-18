"""Tests for FastAPI app factory, headers, CORS, error handlers, and startup."""

from pathlib import Path

import pytest
from alembic import command
from fastapi.testclient import TestClient

import origintrace
from origintrace.api import main as api_main
from origintrace.api.main import create_app
from origintrace.api.settings import get_settings
from origintrace.db import migrate
from origintrace.db.session import create_all_tables, create_db_engine


def test_health_security_headers_and_http_errors(client: TestClient) -> None:
    """Verify /health, security headers, 404/405 JSON shapes, and OpenAPI."""
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "version": origintrace.__version__}
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["Referrer-Policy"] == "no-referrer"

    res_404 = client.get("/does-not-exist")
    assert res_404.status_code == 404
    assert res_404.headers["X-Content-Type-Options"] == "nosniff"
    assert res_404.json()["error"]["code"] == "not_found"

    res_405 = client.delete("/health")
    assert res_405.status_code == 405
    assert res_405.json()["error"]["code"] == "method_not_allowed"

    res_422 = client.post("/auth/register", json={})
    assert res_422.status_code == 422
    assert res_422.headers["Cache-Control"] == "no-store"
    assert res_422.headers["X-Content-Type-Options"] == "nosniff"
    body_422 = res_422.json()["error"]
    assert body_422["code"] == "validation_error"
    assert isinstance(body_422["fields"], list)

    secret_pw = "SuperSecret-Value-123"
    res_bad = client.post(
        "/auth/register",
        json={"email": "not-an-email", "password": secret_pw},
    )
    assert res_bad.status_code == 422
    assert secret_pw not in res_bad.text

    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = set(openapi.json()["paths"].keys())
    assert {
        "/health",
        "/auth/register",
        "/auth/login",
        "/auth/logout",
        "/auth/me",
    }.issubset(paths)


def test_unhandled_exception_returns_safe_500(db_url: str) -> None:
    """Verify unhandled exceptions return 500 without leaking secrets or traceback."""
    app = create_app(db_url)

    @app.get("/_test_boom")
    def _boom() -> None:
        raise RuntimeError("boom-secret")

    with TestClient(app, raise_server_exceptions=False) as test_client:
        res = test_client.get("/_test_boom")
        assert res.status_code == 500
        assert res.json() == {
            "error": {
                "code": "internal_error",
                "message": "Something went wrong on our side.",
            }
        }
        assert "boom-secret" not in res.text
        assert "Traceback" not in res.text


def test_cors_and_settings_validation(
    db_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CORS middleware behavior and get_settings validation/repr."""
    with TestClient(create_app(db_url)) as no_cors_client:
        res = no_cors_client.get(
            "/health", headers={"Origin": "http://localhost:5173"}
        )
        assert "access-control-allow-origin" not in res.headers

    monkeypatch.setenv("ORIGINTRACE_CORS_ORIGINS", "http://localhost:5173")
    with TestClient(create_app(db_url)) as cors_client:
        ok_pre = cors_client.options(
            "/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert (
            ok_pre.headers.get("access-control-allow-origin")
            == "http://localhost:5173"
        )

        bad_pre = cors_client.options(
            "/health",
            headers={
                "Origin": "http://evil.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert (
            bad_pre.headers.get("access-control-allow-origin")
            != "http://evil.example"
        )

    for bad_origin in ("*", "ftp://x"):
        monkeypatch.setenv("ORIGINTRACE_CORS_ORIGINS", bad_origin)
        with pytest.raises(ValueError):
            get_settings(db_url)
    monkeypatch.delenv("ORIGINTRACE_CORS_ORIGINS", raising=False)

    for bad_ttl in ("0", "721", "abc"):
        monkeypatch.setenv("ORIGINTRACE_TOKEN_TTL_HOURS", bad_ttl)
        with pytest.raises(ValueError):
            get_settings(db_url)
    monkeypatch.delenv("ORIGINTRACE_TOKEN_TTL_HOURS", raising=False)

    settings = get_settings(db_url)
    assert settings.token_ttl_hours == 24
    assert db_url not in repr(settings)


def test_startup_safety_rejects_unmigrated_or_outdated_db(
    tmp_path: Path,
) -> None:
    """Verify create_app fails on startup for unmigrated or outdated DBs."""
    assert not hasattr(api_main, "app")

    unmigrated_path = tmp_path / "unmigrated.db"
    unmigrated_url = f"sqlite:///{unmigrated_path.as_posix()}"
    eng = create_db_engine(unmigrated_url)
    create_all_tables(eng)
    eng.dispose()

    with pytest.raises(RuntimeError) as exc_info:
        with TestClient(create_app(unmigrated_url)):
            pass
    assert str(unmigrated_path) not in str(exc_info.value)

    old_path = tmp_path / "old.db"
    old_url = f"sqlite:///{old_path.as_posix()}"
    command.upgrade(migrate.get_alembic_config(old_url), "0001")
    with pytest.raises(RuntimeError):
        with TestClient(create_app(old_url)):
            pass
