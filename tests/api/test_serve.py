"""Tests for combined production serving (API under /api + static frontend)."""

import io
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api import serve as api_serve
from origintrace.api.main import create_app
from origintrace.api.settings import get_settings
from origintrace.db import migrate
from origintrace.db.session import create_all_tables, create_db_engine


def _make_frontend_dir(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text(
        "<!doctype html><html><body>OriginTrace SPA</body></html>",
        encoding="utf-8",
    )
    (assets / "app.abc123.js").write_text(
        "console.info('app');", encoding="utf-8"
    )
    (assets / "app.abc123.css").write_text(
        "body { margin: 0; }", encoding="utf-8"
    )
    (dist / "favicon.ico").write_bytes(b"\x00\x00\x01\x00")
    (dist / ".secret").write_text("do-not-serve", encoding="utf-8")
    return dist


def test_production_app_static_spa_security_and_e2e(
    tmp_path: Path,
    db_url: str,
    signing_key_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify /api mounting, SPA fallback, caching, traversal, CSP, and E2E."""
    _ = signing_key_path
    dist = _make_frontend_dir(tmp_path)
    monkeypatch.setenv("ORIGINTRACE_RATE_LIMIT_ENABLED", "false")

    app = api_serve.create_production_app(db_url, frontend_dir=str(dist))
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/nothing").status_code == 404

        # SPA index & fallback
        r_root = client.get("/")
        assert r_root.status_code == 200
        assert "OriginTrace SPA" in r_root.text
        assert r_root.headers["Cache-Control"] == "no-cache"
        assert "default-src 'self'" in r_root.headers["Content-Security-Policy"]
        for hdr in (
            "X-Content-Type-Options",
            "X-Frame-Options",
            "Referrer-Policy",
            "Permissions-Policy",
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
        ):
            assert hdr in r_root.headers

        assert "OriginTrace SPA" in client.get("/records/abc").text
        assert "OriginTrace SPA" in client.get("/login").text

        # Asset serving, HEAD, ETag 304
        r_js = client.get("/assets/app.abc123.js")
        assert r_js.status_code == 200
        assert "javascript" in r_js.headers["content-type"]
        assert "immutable" in r_js.headers["Cache-Control"]
        etag = r_js.headers["ETag"]
        assert client.head("/assets/app.abc123.js").status_code == 200
        assert (
            client.get(
                "/assets/app.abc123.js", headers={"If-None-Match": etag}
            ).status_code
            == 304
        )

        # Missing extension files & dotfiles -> 404 JSON
        for missing in ("/missing.js", "/assets/nope.css", "/.secret"):
            r_miss = client.get(missing)
            assert r_miss.status_code == 404
            assert r_miss.json()["error"]["code"] == "not_found"

        # Path traversal & NUL rejection
        for bad_path in (
            "/../x",
            "/%2e%2e/x",
            "/assets/../../etc/passwd",
            "/assets\\app.abc123.js",
            "/index%00.html",
        ):
            r_bad = client.get(bad_path)
            assert r_bad.status_code in (404, 200)
            assert "do-not-serve" not in r_bad.text

        # Docs & API CSP
        r_docs = client.get("/api/docs")
        assert r_docs.status_code == 200
        assert "default-src 'none'" not in r_docs.headers.get(
            "Content-Security-Policy", ""
        )
        r_api_404 = client.get("/api/nothing")
        assert (
            r_api_404.headers["Content-Security-Policy"]
            == "default-src 'none'; frame-ancestors 'none'"
        )
        assert "Strict-Transport-Security" not in r_root.headers

        # E2E register + public verify through /api
        client.post(
            "/api/auth/register",
            json={"email": "prod@example.com", "password": "Strong-Pass-123"},
        )
        tok = client.post(
            "/api/auth/login",
            json={"email": "prod@example.com", "password": "Strong-Pass-123"},
        ).json()["access_token"]
        buf = io.BytesIO()
        Image.new("RGB", (16, 16), color=(1, 2, 3)).save(buf, format="PNG")
        reg = client.post(
            "/api/records",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("img.png", buf.getvalue(), "image/png")},
            data={"registered_by": "alice"},
        )
        assert reg.status_code == 201
        ver = client.post(
            "/api/verify",
            files={"file": ("img.png", buf.getvalue(), "image/png")},
        )
        assert ver.status_code == 200
        assert ver.json()["outcome"] == "exact_match"

    # Symlink pointing outside frontend_dir is rejected
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-secret", encoding="utf-8")
    link_path = dist / "escape.txt"
    try:
        os.symlink(outside, link_path)
    except (OSError, NotImplementedError):
        pass
    else:
        with TestClient(app) as client:
            r_sym = client.get("/escape.txt")
            assert r_sym.status_code == 404
            assert "outside-secret" not in r_sym.text


def test_production_env_docs_hsts_missing_frontend_and_unmigrated_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify production docs/HSTS flags, missing frontend_dir, and DB check."""
    dist = _make_frontend_dir(tmp_path)
    db_file = tmp_path / "prod.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    monkeypatch.setenv("ORIGINTRACE_ENV", "production")
    monkeypatch.setenv("ORIGINTRACE_HSTS", "true")
    monkeypatch.delenv("ORIGINTRACE_ENABLE_DOCS", raising=False)

    with TestClient(
        api_serve.create_production_app(db_url, frontend_dir=str(dist))
    ) as client:
        r = client.get("/")
        assert (
            r.headers["Strict-Transport-Security"]
            == "max-age=31536000; includeSubDomains"
        )
        assert "preload" not in r.headers["Strict-Transport-Security"]
        assert client.get("/api/docs").status_code == 404
        assert client.get("/api/openapi.json").status_code == 404

    monkeypatch.setenv("ORIGINTRACE_ENABLE_DOCS", "true")
    with TestClient(
        api_serve.create_production_app(db_url, frontend_dir=None)
    ) as api_only:
        assert api_only.get("/").status_code == 404
        assert api_only.get("/api/docs").status_code == 200

    empty_dir = tmp_path / "empty_dist"
    empty_dir.mkdir()
    with pytest.raises(RuntimeError) as exc_info:
        api_serve.create_production_app(db_url, frontend_dir=str(empty_dir))
    assert str(empty_dir) not in str(exc_info.value)
    assert "Frontend build not found." in str(exc_info.value)

    unmig_url = f"sqlite:///{(tmp_path / 'unmig.db').as_posix()}"
    eng = create_db_engine(unmig_url)
    create_all_tables(eng)
    eng.dispose()
    with pytest.raises(RuntimeError) as db_exc:
        with TestClient(api_serve.create_production_app(unmig_url)):
            pass
    assert str(tmp_path) not in str(db_exc.value)

    for bad_env in ("ORIGINTRACE_ENABLE_DOCS", "ORIGINTRACE_HSTS"):
        monkeypatch.setenv(bad_env, "maybe")
        with pytest.raises(ValueError):
            get_settings(db_url)
        monkeypatch.delenv(bad_env, raising=False)

    # Standalone create_app still serves at "/" with docs in dev
    monkeypatch.setenv("ORIGINTRACE_ENV", "development")
    with TestClient(create_app(db_url)) as dev_client:
        assert dev_client.get("/health").status_code == 200
        assert dev_client.get("/docs").status_code == 200
