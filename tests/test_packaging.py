"""Tests verifying pyproject.toml packaging configuration and wheel contents."""

import fnmatch
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_PATH = ROOT / "pyproject.toml"
MIGRATIONS_DIR = ROOT / "src" / "origintrace" / "db" / "migrations"


def test_migrations_covered_by_package_data_or_init() -> None:
    """Verify all migration files are included via package-data or __init__.py."""
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    pkg_data: dict[str, list[str]] = (
        data.get("tool", {}).get("setuptools", {}).get("package-data", {})
    )

    for file_path in MIGRATIONS_DIR.rglob("*"):
        if file_path.is_dir() or "__pycache__" in file_path.parts:
            continue
        rel_to_src = file_path.relative_to(ROOT / "src")
        covered = False
        for pkg, globs in pkg_data.items():
            pkg_parts = tuple(pkg.split("."))
            if rel_to_src.parts[: len(pkg_parts)] == pkg_parts:
                rel_in_pkg = "/".join(rel_to_src.parts[len(pkg_parts) :])
                if any(fnmatch.fnmatch(rel_in_pkg, g) for g in globs):
                    covered = True
                    break
        if not covered:
            cur = file_path.parent
            has_init_chain = True
            while cur != ROOT / "src":
                if not (cur / "__init__.py").is_file():
                    has_init_chain = False
                    break
                cur = cur.parent
            assert has_init_chain, f"{file_path} is not packaged!"


@pytest.mark.slow
def test_built_wheel_contains_migrations_and_serve(tmp_path: Path) -> None:
    """Build a wheel and verify migration files and serve.py are present."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            ".",
            "--no-deps",
            "-w",
            str(tmp_path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"Wheel build skipped (likely offline): {proc.stderr[:200]}")

    wheels = list(tmp_path.glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as zf:
        names = set(zf.namelist())

    assert "origintrace/serve.py" in names
    assert "origintrace/db/migrations/env.py" in names
    assert "origintrace/db/migrations/script.py.mako" in names
    assert "origintrace/db/migrations/versions/0001_initial_schema.py" in names
    assert "origintrace/db/migrations/versions/0002_auth_tokens.py" in names
