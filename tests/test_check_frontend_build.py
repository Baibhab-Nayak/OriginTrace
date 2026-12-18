"""Tests for scripts/check_frontend_build.py."""

from pathlib import Path

import pytest

from scripts import check_frontend_build


def _make_clean_dist(dist: Path) -> None:
    (dist / "assets").mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text(
        '<!doctype html><html><head><link rel="icon" href="/favicon.svg"></head>'
        '<body><div id="root"></div><script type="module" src="/assets/app.js"></script></body></html>',
        encoding="utf-8",
    )
    (dist / "favicon.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg"></svg>', encoding="utf-8"
    )
    (dist / "assets" / "app.js").write_text(
        'console.log("ok");', encoding="utf-8"
    )
    (dist / "assets" / "app.css").write_text(
        "body{margin:0;}", encoding="utf-8"
    )


def test_check_dist_rules(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    _make_clean_dist(clean)
    assert check_frontend_build.check_dist(clean) == []
    assert check_frontend_build.main(["--dist", str(clean)]) == 0
    assert check_frontend_build.main(["--dist", str(tmp_path / "missing")]) == 3

    # Missing favicon
    d1 = tmp_path / "d1"
    _make_clean_dist(d1)
    (d1 / "favicon.svg").unlink()
    assert check_frontend_build.check_dist(d1)

    # Inline script
    d2 = tmp_path / "d2"
    _make_clean_dist(d2)
    (d2 / "index.html").write_text(
        "<html><body><script>alert(1)</script></body></html>", encoding="utf-8"
    )
    assert check_frontend_build.check_dist(d2)

    # External URL
    d3 = tmp_path / "d3"
    _make_clean_dist(d3)
    (d3 / "assets" / "app.js").write_text(
        'const u = "https://evil.example/track";', encoding="utf-8"
    )
    assert check_frontend_build.check_dist(d3)

    # Map file & localhost
    d4 = tmp_path / "d4"
    _make_clean_dist(d4)
    (d4 / "assets" / "app.js.map").write_text("{}", encoding="utf-8")
    (d4 / "assets" / "app.js").write_text(
        'const h = "http://127.0.0.1:8000";', encoding="utf-8"
    )
    assert len(check_frontend_build.check_dist(d4)) >= 2

    # Font outside assets/
    d5 = tmp_path / "d5"
    _make_clean_dist(d5)
    (d5 / "font.woff2").write_bytes(b"woff2")
    assert check_frontend_build.check_dist(d5)

    # Budget exceeded
    assert check_frontend_build.main(["--dist", str(clean), "--max-js-kb", "0.001"]) == 1


def test_real_frontend_dist_if_present() -> None:
    dist = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if not dist.is_dir():
        pytest.skip("frontend/dist not built")
    assert check_frontend_build.check_dist(dist) == []
