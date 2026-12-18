"""Coverage threshold gate for OriginTrace."""

import argparse
import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_CRITICAL_FILES = (
    "origintrace/core/hashing.py",
    "origintrace/core/canonical.py",
    "origintrace/core/signing.py",
    "origintrace/core/records.py",
    "origintrace/core/verify.py",
    "origintrace/core/chain.py",
)


@dataclass(frozen=True)
class GateRules:
    """Minimum required coverage percentages."""

    core_min: float = 90.0
    critical_min: float = 95.0
    other_min: float = 85.0
    total_min: float = 90.0
    critical_files: tuple[str, ...] = DEFAULT_CRITICAL_FILES


def _normalize_path(raw: str) -> str:
    norm = raw.replace("\\", "/")
    idx = norm.find("origintrace/")
    if idx != -1:
        return norm[idx:]
    return norm


def evaluate(data: dict[str, Any], rules: GateRules | None = None) -> list[str]:
    """Evaluate coverage JSON data against GateRules and return violation lines."""
    cfg = rules or GateRules()
    files = data.get("files")
    totals = data.get("totals")
    if not isinstance(files, dict) or not isinstance(totals, dict):
        raise ValueError("Invalid coverage JSON structure.")

    critical_set = set(cfg.critical_files)
    seen_critical: set[str] = set()
    violations: list[str] = []

    other_covered = 0.0
    other_stmts = 0

    for raw_path, entry in sorted(files.items()):
        if not isinstance(entry, dict):
            continue
        summary = entry.get("summary")
        if not isinstance(summary, dict):
            continue
        num_stmts = int(summary.get("num_statements", 0))
        if num_stmts == 0:
            continue

        norm = _normalize_path(raw_path)
        pct = float(summary.get("percent_covered", 0.0))

        if norm in critical_set:
            seen_critical.add(norm)
            if pct < cfg.critical_min:
                violations.append(
                    f"{norm}: {pct:.1f}% is below {cfg.critical_min:.1f}%"
                )
        elif norm.startswith("origintrace/core/"):
            if pct < cfg.core_min:
                violations.append(
                    f"{norm}: {pct:.1f}% is below {cfg.core_min:.1f}%"
                )
        elif norm.startswith("origintrace/"):
            covered = summary.get("covered_lines")
            if isinstance(covered, (int, float)):
                other_covered += float(covered)
            else:
                other_covered += (pct / 100.0) * num_stmts
            other_stmts += num_stmts

    for req in cfg.critical_files:
        if req not in seen_critical:
            violations.append(
                f"{req}: 0.0% is below {cfg.critical_min:.1f}% (missing)"
            )

    if other_stmts > 0:
        other_pct = (other_covered / other_stmts) * 100.0
        if other_pct < cfg.other_min:
            violations.append(
                f"origintrace/other: {other_pct:.1f}% is below {cfg.other_min:.1f}%"
            )

    total_pct = float(totals.get("percent_covered", 0.0))
    if total_pct < cfg.total_min:
        violations.append(
            f"total: {total_pct:.1f}% is below {cfg.total_min:.1f}%"
        )

    return violations


def main(argv: list[str] | None = None) -> int:
    """Run pytest coverage (or read --coverage-json) and enforce thresholds."""
    parser = argparse.ArgumentParser(description="OriginTrace coverage gate.")
    parser.add_argument(
        "--coverage-json",
        help="Path to an existing pytest-cov JSON report.",
    )
    args = parser.parse_args(argv)

    data: dict[str, Any]
    if args.coverage_json:
        try:
            raw = Path(args.coverage_json).read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Error: Could not read coverage JSON: {exc}", file=sys.stderr)
            return 3
    else:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
            json_path = Path(tmp_dir) / "coverage.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-p",
                    "no:cacheprovider",
                    "-q",
                    "--cov=origintrace",
                    f"--cov-report=json:{json_path}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                combined = (proc.stdout or "") + (
                    "\n" + proc.stderr if proc.stderr else ""
                )
                for line in combined.splitlines()[-40:]:
                    print(line)
                print("Coverage gate: FAILED")
                return 1
            try:
                data = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                print(f"Error: Invalid coverage JSON: {exc}", file=sys.stderr)
                return 3

    try:
        violations = evaluate(data)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3

    for line in violations:
        print(line)

    if violations:
        print("Coverage gate: FAILED")
        return 1
    print("Coverage gate: PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
