"""Tests for scripts/demo_all.py."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_IGNORE = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "node_modules",
}


def _repo_file_list(root: Path) -> set[str]:
    files: set[str] = set()
    for p in root.rglob("*"):
        if any(part in _IGNORE for part in p.parts):
            continue
        if p.is_file():
            files.add(p.relative_to(root).as_posix())
    return files


@pytest.mark.slow
def test_demo_all_runs_cleanly_and_leaves_repo_untouched() -> None:
    before = _repo_file_list(ROOT)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "demo_all.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    after = _repo_file_list(ROOT)

    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert "Demo complete: 8 steps passed" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr
    assert "PRIVATE KEY" not in proc.stdout
    assert after == before
