"""Final release verification runner for OriginTrace."""

import argparse
import subprocess
import sys
from pathlib import Path


def _run_step(name: str, cmd: list[str], cwd: Path) -> str:
    print(f"==> {name}", flush=True)
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return "PASS"

    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    for line in combined.splitlines()[-40:]:
        print(line)
    return "FAIL"


def main(argv: list[str] | None = None, root: Path | None = None) -> int:
    """Run all final verification steps and print a summary table."""
    parser = argparse.ArgumentParser(description="Run OriginTrace final checks.")
    parser.add_argument("--skip-frontend", action="store_true")
    parser.add_argument("--audit", action="store_true")
    parser.add_argument("--mutation", action="store_true")
    args = parser.parse_args(argv)

    repo_root = (root or Path(__file__).resolve().parent.parent).resolve()
    results: list[tuple[str, str]] = []

    results.append(
        (
            _run_step(
                "Security lint",
                [sys.executable, str(repo_root / "scripts" / "security_lint.py")],
                repo_root,
            ),
            "Security lint",
        )
    )

    rel_cmd = [sys.executable, str(repo_root / "scripts" / "release_check.py")]
    if args.skip_frontend:
        rel_cmd.append("--skip-frontend")
    if args.audit:
        rel_cmd.append("--audit")
    results.append((_run_step("Release check", rel_cmd, repo_root), "Release check"))

    results.append(
        (
            _run_step(
                "Coverage gate",
                [sys.executable, str(repo_root / "scripts" / "coverage_gate.py")],
                repo_root,
            ),
            "Coverage gate",
        )
    )

    results.append(
        (
            _run_step(
                "Demo",
                [sys.executable, str(repo_root / "scripts" / "demo_all.py")],
                repo_root,
            ),
            "Demo",
        )
    )

    dist_dir = repo_root / "frontend" / "dist"
    if args.skip_frontend or not dist_dir.is_dir():
        print("==> Frontend build check", flush=True)
        print("Skipped (frontend/dist not built or --skip-frontend).")
        results.append(("SKIPPED", "Frontend build check"))
    else:
        results.append(
            (
                _run_step(
                    "Frontend build check",
                    [
                        sys.executable,
                        str(repo_root / "scripts" / "check_frontend_build.py"),
                    ],
                    repo_root,
                ),
                "Frontend build check",
            )
        )

    if args.mutation:
        results.append(
            (
                _run_step(
                    "Mutation smoke test",
                    [
                        sys.executable,
                        str(repo_root / "scripts" / "mutation_smoke.py"),
                        "--max",
                        "30",
                    ],
                    repo_root,
                ),
                "Mutation smoke test",
            )
        )
    else:
        print("==> Mutation smoke test", flush=True)
        print("Skipped (pass --mutation to run).")
        results.append(("SKIPPED", "Mutation smoke test"))

    results.append(
        (
            _run_step(
                "Review bundle",
                [
                    sys.executable,
                    str(repo_root / "scripts" / "make_review_bundle.py"),
                    "--out",
                    "review-bundle.zip",
                ],
                repo_root,
            ),
            "Review bundle",
        )
    )

    print()
    for status, label in results:
        print(f"{status:<8} {label}")

    return 1 if any(status == "FAIL" for status, _ in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
