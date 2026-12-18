"""Pre-release verification runner for OriginTrace."""

import argparse
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

try:
    from scripts import scan_secrets
except ModuleNotFoundError:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scripts import scan_secrets

_PLACEHOLDER_TOKENS = ("YOUR_GITHUB_USERNAME", "SECURITY_CONTACT_EMAIL")
_MAX_SCAN_BYTES = 2 * 1024 * 1024


def _run_step(
    name: str, cmd: list[str], cwd: Path
) -> tuple[str, list[str]]:
    print(f"==> {name}", flush=True)
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return "PASS", []

    combined = (proc.stdout or "") + (
        "\n" + proc.stderr if proc.stderr else ""
    )
    tail = combined.splitlines()[-40:]
    for line in tail:
        print(line)
    return "FAIL", tail


def _check_placeholders(root: Path) -> str:
    print("==> Placeholders", flush=True)
    hits: list[str] = []
    for file_path in scan_secrets.list_files(root):
        try:
            if file_path.stat().st_size > _MAX_SCAN_BYTES:
                continue
            raw = file_path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        rel = file_path.relative_to(root).as_posix()
        if rel == "scripts/release_check.py" or rel == "tests/test_release_check.py":
            continue
        matched = [tok for tok in _PLACEHOLDER_TOKENS if tok in text]
        if matched:
            hits.append(f"  {rel}: {', '.join(matched)}")

    if hits:
        for hit in hits:
            print(hit)
        print("Fill these in before publishing.")
        return "WARN"
    return "PASS"


def main(argv: list[str] | None = None, root: Path | None = None) -> int:
    """Run all release readiness checks and print a summary table."""
    parser = argparse.ArgumentParser(
        description="Run OriginTrace release readiness checks."
    )
    parser.add_argument(
        "--skip-frontend",
        action="store_true",
        help="Skip frontend npm checks.",
    )
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Run dependency vulnerability audits (pip-audit and npm audit).",
    )
    args = parser.parse_args(argv)

    repo_root = (root or Path(__file__).resolve().parent.parent).resolve()
    summary: list[tuple[str, str]] = []

    status_sec, _ = _run_step(
        "Secret scan",
        [sys.executable, str(repo_root / "scripts" / "scan_secrets.py")],
        repo_root,
    )
    summary.append((status_sec, "Secret scan"))

    status_py, _ = _run_step(
        "Python checks",
        [sys.executable, str(repo_root / "scripts" / "check.py")],
        repo_root,
    )
    summary.append((status_py, "Python checks"))

    npm_path = shutil.which("npm.cmd") or shutil.which("npm")
    frontend_dir = repo_root / "frontend"

    if args.skip_frontend:
        print("==> Frontend checks", flush=True)
        print("Skipped (--skip-frontend).")
        summary.append(("SKIPPED", "Frontend checks"))
    elif npm_path is None:
        print("==> Frontend checks", flush=True)
        print("Warning: npm not found on PATH; skipping frontend checks.")
        summary.append(("SKIPPED", "Frontend checks"))
    elif not (frontend_dir / "node_modules").is_dir():
        print("==> Frontend checks", flush=True)
        print("Run npm install in frontend/ first.")
        summary.append(("FAIL", "Frontend checks"))
    else:
        status_fe, _ = _run_step(
            "Frontend checks",
            [npm_path, "run", "check"],
            frontend_dir,
        )
        summary.append((status_fe, "Frontend checks"))

    if args.audit:
        print("==> Dependency audit", flush=True)
        if importlib.util.find_spec("pip_audit") is None:
            print("pip-audit is not installed")
            summary.append(("SKIPPED", "Python dependency audit"))
        else:
            status_pa, _ = _run_step(
                "Python dependency audit",
                [sys.executable, "-m", "pip_audit"],
                repo_root,
            )
            summary.append((status_pa, "Python dependency audit"))

        if npm_path is None:
            print("npm not found; skipping npm audit.")
            summary.append(("SKIPPED", "Frontend dependency audit"))
        else:
            status_na, _ = _run_step(
                "Frontend dependency audit",
                [npm_path, "audit", "--audit-level=high"],
                frontend_dir,
            )
            summary.append((status_na, "Frontend dependency audit"))

    status_ph = _check_placeholders(repo_root)
    summary.append((status_ph, "Placeholders"))

    print()
    for st, label in summary:
        print(f"{st:<8} {label}")

    has_fail = any(st == "FAIL" for st, _label in summary)
    return 1 if has_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
