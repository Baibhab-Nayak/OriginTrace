"""Deterministic, secret-free review bundle generator."""

import argparse
import hashlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

try:
    from scripts import scan_secrets
except ModuleNotFoundError:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scripts import scan_secrets

MAX_BUNDLE_BYTES = 50 * 1024 * 1024
_FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".devdata",
        "keys",
        "coverage",
    }
)


def _should_exclude(rel_posix: str, file_path: Path, out_resolved: Path) -> bool:
    if file_path.resolve() == out_resolved:
        return True
    parts = rel_posix.split("/")
    name = parts[-1]
    if any(part in _EXCLUDED_DIRS for part in parts[:-1]):
        return True
    if name.startswith("review-bundle") and name.endswith(".zip"):
        return True
    if name.startswith("test") and name.endswith(".jpg"):
        return True
    if name.endswith(
        (".pyc", ".db", ".sqlite", ".sqlite3", ".pem", ".key", ".p12", ".pfx", ".zip")
    ) and not name.endswith(".pub.pem"):
        return True
    if (name == ".env" or name.startswith(".env.")) and name != ".env.example":
        return True
    if name.endswith(".origintrace.json") and not (
        rel_posix.startswith("docs/examples/")
        or rel_posix.startswith("tests/fixtures/")
    ):
        return True
    return False


def _git_log_text(root: Path) -> str | None:
    if not (root / ".git").exists() or not shutil.which("git"):
        return None
    try:
        proc = subprocess.run(
            ["git", "log", "--oneline", "-n", "200"],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _write_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def build_bundle(
    root: Path, out_path: Path, use_git: bool = True
) -> tuple[int, int, str]:
    """Create a deterministic zip bundle after running secret scan."""
    resolved_root = root.resolve()
    out_resolved = out_path.resolve()

    findings = scan_secrets.scan(resolved_root, use_git=use_git)
    if findings:
        for finding in findings:
            line_str = str(finding.line) if finding.line is not None else "-"
            print(f"{finding.path}:{line_str}: {finding.rule}")
        print("Bundle NOT created because the secret scan found problems.")
        raise SystemExit(2)

    included: list[tuple[str, Path]] = []
    total_uncompressed = 0

    for file_path in scan_secrets.list_files(resolved_root, use_git=use_git):
        try:
            resolved_file = file_path.resolve()
            if not resolved_file.is_relative_to(resolved_root):
                continue
        except OSError:
            continue

        rel_posix = file_path.relative_to(resolved_root).as_posix()
        if _should_exclude(rel_posix, file_path, out_resolved):
            continue

        size = file_path.stat().st_size
        total_uncompressed += size
        if total_uncompressed > MAX_BUNDLE_BYTES:
            print(
                f"Error: Total bundle size exceeds {MAX_BUNDLE_BYTES} bytes.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        included.append((rel_posix, file_path))

    included.sort(key=lambda item: item[0])

    manifest_lines: list[str] = []
    file_data: list[tuple[str, bytes]] = []
    for rel_posix, file_path in included:
        raw = file_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        manifest_lines.append(f"{digest}  {len(raw)}  {rel_posix}")
        file_data.append((rel_posix, raw))

    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    git_log = _git_log_text(resolved_root)

    out_resolved.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_resolved, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _write_entry(zf, "MANIFEST.txt", manifest_bytes)
        if git_log is not None:
            _write_entry(zf, "GIT_LOG.txt", git_log.encode("utf-8"))
        for rel_posix, raw in file_data:
            _write_entry(zf, rel_posix, raw)

    bundle_bytes = out_resolved.read_bytes()
    bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()
    return len(included), len(bundle_bytes), bundle_sha


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for make_review_bundle.py."""
    parser = argparse.ArgumentParser(
        description="Create a deterministic, secret-free review zip bundle."
    )
    parser.add_argument("--root", default=".", help="Repository root path.")
    parser.add_argument("--out", default=None, help="Output zip file path.")
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Walk directory instead of using git ls-files.",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    out_path = Path(args.out) if args.out else root / "review-bundle.zip"
    if not out_path.is_absolute():
        out_path = (Path.cwd() / out_path).resolve()

    try:
        count, comp_size, sha = build_bundle(root, out_path, use_git=not args.no_git)
    except SystemExit as exc:
        return int(exc.code) if exc.code is not None else 2

    print(f"Bundle path: {out_path}")
    print(f"File count: {count}")
    print(f"Compressed size: {comp_size}")
    print(f"SHA-256: {sha}")
    print(
        "Send this file for review. "
        "It contains no keys, databases or environment files."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
