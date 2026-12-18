"""Secret and artifact scanner for OriginTrace."""

import argparse
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_SKIP_DIRS = frozenset(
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
        "coverage",
    }
)

_MAX_CONTENT_BYTES = 2 * 1024 * 1024
_MAX_FILE_BYTES = 5 * 1024 * 1024

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |ENCRYPTED |OPENSSH )?PRIVATE KEY-----"
    r"([\s\S]*?)"
    r"-----END (?:RSA |EC |ENCRYPTED |OPENSSH )?PRIVATE KEY-----"
)
_GHP_RE = re.compile(r"ghp_[A-Za-z0-9]{36}")
_GH_PAT_RE = re.compile(r"github_pat_\w{50,}")
_AWS_KEY_RE = re.compile(r"AKIA[A-Z0-9]{16}")
_SLACK_RE = re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")
_API_KEY_RE = re.compile(r"(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,})")
_GOOGLE_KEY_RE = re.compile(r"AIza[A-Za-z0-9_-]{35}")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{40,}")
_HARDCODED_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|token|api_key)\b\s*[:=]\s*"
    r"(['\"])([^\s'\"]{12,})\1"
)


@dataclass(frozen=True)
class Finding:
    """Single secret-scan finding without any matched secret text."""

    path: str
    line: int | None
    rule: str


def _is_within(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def list_files(root: Path, use_git: bool = True) -> list[Path]:
    """List non-ignored files under root using git ls-files or directory walk."""
    resolved_root = root.resolve()

    if use_git and (resolved_root / ".git").exists() and shutil.which("git"):
        try:
            proc = subprocess.run(
                [
                    "git",
                    "ls-files",
                    "-z",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                ],
                cwd=resolved_root,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                files: list[Path] = []
                for raw in proc.stdout.split(b"\x00"):
                    if not raw:
                        continue
                    candidate = resolved_root / raw.decode("utf-8", errors="replace")
                    if _is_within(candidate, resolved_root) and candidate.is_file():
                        files.append(candidate)
                return sorted(set(files))
        except (OSError, subprocess.SubprocessError):
            pass

    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved_root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS
        )
        cur_dir = Path(dirpath)
        for fname in sorted(filenames):
            candidate = cur_dir / fname
            if _is_within(candidate, resolved_root) and candidate.is_file():
                collected.append(candidate)
    return sorted(collected)


def _is_test_path(rel_posix: str) -> bool:
    return (
        rel_posix.startswith("tests/")
        or "/test/" in rel_posix
        or rel_posix.endswith(".test.ts")
        or rel_posix.endswith(".test.tsx")
        or rel_posix.endswith(".spec.ts")
        or rel_posix.endswith(".spec.tsx")
    )


def _check_filename(rel_posix: str, size: int) -> list[Finding]:
    findings: list[Finding] = []
    name = rel_posix.rsplit("/", 1)[-1]
    parts = rel_posix.split("/")

    if (name == ".env" or name.startswith(".env.")) and name not in {
        ".env.example",
        ".env.sample",
    }:
        findings.append(Finding(rel_posix, None, "env-file"))

    if name.endswith((".pem", ".key", ".p12", ".pfx")) and not name.endswith(
        ".pub.pem"
    ):
        findings.append(Finding(rel_posix, None, "key-file"))

    if "keys" in parts[:-1] and name != ".gitkeep":
        findings.append(Finding(rel_posix, None, "key-directory"))

    if name.endswith((".db", ".sqlite", ".sqlite3")):
        findings.append(Finding(rel_posix, None, "database-file"))

    if name.endswith(".origintrace.json") and not (
        rel_posix.startswith("docs/examples/")
        or rel_posix.startswith("tests/fixtures/")
    ):
        findings.append(Finding(rel_posix, None, "record-file"))

    if size > _MAX_FILE_BYTES:
        findings.append(Finding(rel_posix, None, "large-file"))

    return findings


def _check_content(rel_posix: str, path: Path, size: int) -> list[Finding]:
    if size > _MAX_CONTENT_BYTES:
        return []
    raw = path.read_bytes()
    if b"\x00" in raw[:8192]:
        return []

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    findings: list[Finding] = []

    for match in _PRIVATE_KEY_BLOCK_RE.finditer(text):
        body_chars = re.sub(r"\s+", "", match.group(1))
        if len(body_chars) >= 60 and re.fullmatch(r"[A-Za-z0-9+/=]+", body_chars):
            start_line = text[: match.start()].count("\n") + 1
            if "secretscan: allow" not in lines[start_line - 1]:
                findings.append(Finding(rel_posix, start_line, "private-key-block"))

    is_test = _is_test_path(rel_posix)
    is_doc = rel_posix.startswith("docs/")
    is_demo = rel_posix.startswith("scripts/") and rel_posix.endswith("_demo.py")

    token_rules: list[tuple[re.Pattern[str], str, bool]] = [
        (_GHP_RE, "github-token", False),
        (_GH_PAT_RE, "github-token", False),
        (_AWS_KEY_RE, "aws-access-key", False),
        (_SLACK_RE, "slack-token", False),
        (_API_KEY_RE, "api-key", False),
        (_GOOGLE_KEY_RE, "google-api-key", False),
        (_BEARER_RE, "bearer-token", is_test),
        (_HARDCODED_RE, "hardcoded-secret", is_test or is_doc or is_demo),
    ]

    for lineno, line_text in enumerate(lines, start=1):
        if "secretscan: allow" in line_text:
            continue
        for pattern, rule_id, skip in token_rules:
            if skip:
                continue
            if pattern.search(line_text):
                findings.append(Finding(rel_posix, lineno, rule_id))

    return findings


def scan(root: Path, use_git: bool = True) -> list[Finding]:
    """Scan files under root for sensitive filenames and secret patterns."""
    resolved_root = root.resolve()
    findings: list[Finding] = []

    for file_path in list_files(resolved_root, use_git=use_git):
        rel_posix = file_path.relative_to(resolved_root).as_posix()
        try:
            size = file_path.stat().st_size
        except OSError:
            continue
        findings.extend(_check_filename(rel_posix, size))
        try:
            findings.extend(_check_content(rel_posix, file_path, size))
        except OSError:
            continue

    return findings


def main(argv: list[str] | None = None) -> int:
    """Run the secret scanner CLI."""
    parser = argparse.ArgumentParser(
        description="Scan repository files for secrets and disallowed artifacts."
    )
    parser.add_argument("--root", default=".", help="Repository root path.")
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Walk directory instead of using git ls-files.",
    )
    args = parser.parse_args(argv)

    root = Path(args.root)
    if not root.is_dir():
        print(f"Error: Invalid root directory: {root}", file=sys.stderr)
        return 3

    findings = scan(root, use_git=not args.no_git)
    for finding in findings:
        line_str = str(finding.line) if finding.line is not None else "-"
        print(f"{finding.path}:{line_str}: {finding.rule}")

    print(f"Secret scan: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
