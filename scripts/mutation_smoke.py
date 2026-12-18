"""AST-based mutation smoke tester for OriginTrace core modules."""

import argparse
import ast
import copy
import os
import random
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DEFAULT_TARGETS = (
    "src/origintrace/core/hashing.py",
    "src/origintrace/core/canonical.py",
    "src/origintrace/core/signing.py",
    "src/origintrace/core/records.py",
    "src/origintrace/core/verify.py",
    "src/origintrace/core/chain.py",
)

_CMP_FLIP: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.GtE,
    ast.GtE: ast.Lt,
    ast.LtE: ast.Gt,
    ast.Gt: ast.LtE,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
}

_COPY_FILES = ("pyproject.toml", "alembic.ini", "README.md", "LICENSE", ".gitignore")
_COPY_DIRS = ("src", "tests", "docs", "scripts")
_SKIP_NAMES = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "node_modules",
        "frontend",
    }
)


@dataclass(frozen=True)
class Mutant:
    """Single deterministic AST mutation specification."""

    rel_path: str
    lineno: int
    operator: str
    old_repr: str
    new_repr: str
    mutated_source: str


def _is_docstring_expr(parent: ast.AST | None, node: ast.AST) -> bool:
    if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Constant):
        return False
    if not isinstance(node.value.value, str):
        return False
    if isinstance(
        parent,
        (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
    ):
        body = getattr(parent, "body", [])
        return bool(body) and body[0] is node
    return False


def _collect_protected_ids(tree: ast.AST) -> set[int]:
    protected: set[int] = set()

    def _mark_subtree(root: ast.AST) -> None:
        for child in ast.walk(root):
            protected.add(id(child))

    for node in ast.walk(tree):
        for field_name in ("returns", "annotation"):
            ann = getattr(node, field_name, None)
            if isinstance(ann, ast.AST):
                _mark_subtree(ann)
        if isinstance(node, ast.JoinedStr):
            _mark_subtree(node)
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__":
                    _mark_subtree(node.value)
        if isinstance(
            node,
            (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            body = getattr(node, "body", [])
            if body and _is_docstring_expr(node, body[0]):
                _mark_subtree(body[0])
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            protected.add(id(node))
    return protected


def generate_mutants_for_source(rel_path: str, source: str) -> list[Mutant]:
    """Generate single-node AST mutants in source order."""
    tree = ast.parse(source)
    protected = _collect_protected_ids(tree)
    candidates: list[tuple[int, int, str, str, str, Callable[[ast.AST], None]]] = []

    def _walk_with_index(root: ast.AST) -> list[ast.AST]:
        nodes: list[ast.AST] = []
        for n in ast.walk(root):
            nodes.append(n)
        return sorted(
            nodes,
            key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)),
        )

    ordered = _walk_with_index(tree)
    node_index = {id(n): idx for idx, n in enumerate(ordered)}

    for idx, node in enumerate(ordered):
        if id(node) in protected:
            continue
        lineno = getattr(node, "lineno", 1)

        if isinstance(node, ast.Compare):
            for op_idx, op in enumerate(node.ops):
                flipped = _CMP_FLIP.get(type(op))
                if flipped is not None:
                    old_name = type(op).__name__
                    new_name = flipped.__name__

                    def _apply_cmp(
                        cloned: ast.AST,
                        target_idx: int = idx,
                        target_op_idx: int = op_idx,
                        new_cls: type[ast.cmpop] = flipped,
                    ) -> None:
                        target = _walk_with_index(cloned)[target_idx]
                        assert isinstance(target, ast.Compare)
                        target.ops[target_op_idx] = new_cls()

                    candidates.append(
                        (lineno, idx, "CmpFlip", old_name, new_name, _apply_cmp)
                    )

        elif isinstance(node, ast.BoolOp):
            new_op: type[ast.boolop] = (
                ast.Or if isinstance(node.op, ast.And) else ast.And
            )
            old_name = type(node.op).__name__
            new_name = new_op.__name__

            def _apply_bool(
                cloned: ast.AST,
                target_idx: int = idx,
                new_cls: type[ast.boolop] = new_op,
            ) -> None:
                target = _walk_with_index(cloned)[target_idx]
                assert isinstance(target, ast.BoolOp)
                target.op = new_cls()

            candidates.append(
                (lineno, idx, "BoolFlip", old_name, new_name, _apply_bool)
            )

        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            old_val = node.value
            new_val = not old_val

            def _apply_const_bool(
                cloned: ast.AST,
                target_idx: int = idx,
                val: bool = new_val,
            ) -> None:
                target = _walk_with_index(cloned)[target_idx]
                assert isinstance(target, ast.Constant)
                target.value = val

            candidates.append(
                (
                    lineno,
                    idx,
                    "ConstFlip",
                    repr(old_val),
                    repr(new_val),
                    _apply_const_bool,
                )
            )

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            # Replace `not X` with `X` in parent
            def _apply_not(
                cloned: ast.AST,
                target_idx: int = idx,
            ) -> None:
                nodes_list = _walk_with_index(cloned)
                target = nodes_list[target_idx]
                assert isinstance(target, ast.UnaryOp)
                for parent in ast.walk(cloned):
                    for fname, fval in ast.iter_fields(parent):
                        if fval is target:
                            setattr(parent, fname, target.operand)
                            return
                        if isinstance(fval, list):
                            for i, item in enumerate(fval):
                                if item is target:
                                    fval[i] = target.operand
                                    return

            candidates.append((lineno, idx, "NotRemove", "not", "", _apply_not))

        elif isinstance(node, ast.Raise):

            def _apply_raise(
                cloned: ast.AST,
                target_idx: int = idx,
            ) -> None:
                target = _walk_with_index(cloned)[target_idx]
                for parent in ast.walk(cloned):
                    for _fname, fval in ast.iter_fields(parent):
                        if isinstance(fval, list):
                            for i, item in enumerate(fval):
                                if item is target:
                                    fval[i] = ast.Pass()
                                    return

            candidates.append(
                (lineno, idx, "RaiseToPass", "raise", "pass", _apply_raise)
            )

        elif (
            isinstance(node, ast.Constant)
            and type(node.value) is int
            and 0 <= node.value <= 1_000_000
        ):
            old_int = node.value
            new_int = old_int + 1

            def _apply_int(
                cloned: ast.AST,
                target_idx: int = idx,
                val: int = new_int,
            ) -> None:
                target = _walk_with_index(cloned)[target_idx]
                assert isinstance(target, ast.Constant)
                target.value = val

            candidates.append(
                (lineno, idx, "IntShift", str(old_int), str(new_int), _apply_int)
            )

    _ = node_index
    mutants: list[Mutant] = []
    for lineno, _idx, op_name, old_r, new_r, mutator in candidates:
        cloned = copy.deepcopy(tree)
        mutator(cloned)
        ast.fix_missing_locations(cloned)
        mutated_src = ast.unparse(cloned) + "\n"
        mutants.append(
            Mutant(
                rel_path=rel_path,
                lineno=lineno,
                operator=op_name,
                old_repr=old_r,
                new_repr=new_r,
                mutated_source=mutated_src,
            )
        )
    return mutants


def sample_mutants(
    mutants_by_file: dict[str, list[Mutant]],
    max_mutants: int,
    seed: int,
) -> list[Mutant]:
    """Deterministically sample mutants, taking at least one per file if available."""
    rng = random.Random(seed)
    chosen: list[Mutant] = []
    remainder: list[Mutant] = []

    for rel in sorted(mutants_by_file):
        items = list(mutants_by_file[rel])
        if not items:
            continue
        pick = rng.choice(items)
        chosen.append(pick)
        for item in items:
            if item is not pick:
                remainder.append(item)

    if len(chosen) >= max_mutants:
        return chosen[:max_mutants]

    rng.shuffle(remainder)
    needed = max_mutants - len(chosen)
    chosen.extend(remainder[:needed])
    return chosen


def classify_outcome(returncode: int | None, timed_out: bool) -> str:
    """Map pytest exit status or timeout to KILLED, SURVIVED, TIMEOUT, or ERROR."""
    if timed_out:
        return "TIMEOUT"
    if returncode == 1:
        return "KILLED"
    if returncode == 0:
        return "SURVIVED"
    return "ERROR"


def compute_kill_rate(killed: int, timeouts: int, survived: int) -> float:
    """Compute kill rate as (killed + timeouts) / (killed + timeouts + survived)."""
    denom = killed + timeouts + survived
    if denom == 0:
        return 1.0
    return (killed + timeouts) / denom


def _copy_project(src_root: Path, dst_root: Path) -> None:
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in _SKIP_NAMES or n.endswith(".zip")}

    for fname in _COPY_FILES:
        src = src_root / fname
        if src.is_file():
            shutil.copy2(src, dst_root / fname)
    for dname in _COPY_DIRS:
        src = src_root / dname
        if src.is_dir():
            shutil.copytree(src, dst_root / dname, ignore=_ignore)


def run_mutation_smoke(
    root: Path,
    targets: list[str],
    max_mutants: int = 30,
    seed: int = 1,
    min_kill_rate: float = 0.8,
    timeout: int = 240,
    report_path: Path | None = None,
    list_only: bool = False,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> int:
    """Generate and evaluate mutants in an isolated temporary copy."""
    mutants_by_file: dict[str, list[Mutant]] = {}
    for rel in targets:
        target_file = (root / rel).resolve()
        if not target_file.is_file():
            print(f"Error: Target file not found: {rel}", file=sys.stderr)
            return 3
        src = target_file.read_text(encoding="utf-8")
        mutants_by_file[rel] = generate_mutants_for_source(rel, src)

    planned = sample_mutants(mutants_by_file, max_mutants=max_mutants, seed=seed)
    if list_only:
        for m in planned:
            print(f"{m.rel_path}:{m.lineno} {m.operator} {m.old_repr} -> {m.new_repr}")
        return 0

    exec_fn = runner or subprocess.run
    out_report = report_path or (root / "mutation-report.txt")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        _copy_project(root, tmp_root)
        tmp_src = str((tmp_root / "src").resolve())
        env = {
            **os.environ,
            "PYTHONPATH": tmp_src,
            "PYTHONDONTWRITEBYTECODE": "1",
        }

        # Sanity check: ensure origintrace imports from the temporary copy.
        probe = exec_fn(
            [
                sys.executable,
                "-c",
                "import origintrace; print(origintrace.__file__)",
            ],
            cwd=tmp_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if probe.returncode != 0:
            print("Error: Could not import origintrace in temp copy.", file=sys.stderr)
            return 3
        imported_file = Path(probe.stdout.strip()).resolve()
        if not imported_file.is_relative_to(tmp_root.resolve()):
            print(
                "Error: Editable install shadows temporary copy.",
                file=sys.stderr,
            )
            return 3

        # Baseline check
        base_cmd = [
            sys.executable,
            "-m",
            "pytest",
            "tests/core",
            "-x",
            "-q",
            "-p",
            "no:cacheprovider",
            "--no-cov",
            "-o",
            "addopts=",
        ]
        baseline = exec_fn(
            base_cmd,
            cwd=tmp_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if baseline.returncode != 0:
            print("Error: Unmutated baseline tests failed.", file=sys.stderr)
            return 3

        lines: list[str] = []
        killed = 0
        timeouts = 0
        survived = 0
        errors = 0
        survivor_lines: list[str] = []

        for m in planned:
            target_copy = tmp_root / m.rel_path
            original_text = target_copy.read_text(encoding="utf-8")
            try:
                target_copy.write_text(m.mutated_source, encoding="utf-8")
                try:
                    proc = exec_fn(
                        base_cmd,
                        cwd=tmp_root,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        check=False,
                    )
                    status = classify_outcome(proc.returncode, timed_out=False)
                except subprocess.TimeoutExpired:
                    status = classify_outcome(None, timed_out=True)
            finally:
                target_copy.write_text(original_text, encoding="utf-8")

            line = (
                f"{m.rel_path}:{m.lineno} {m.operator} "
                f"{m.old_repr} -> {m.new_repr}: {status}"
            )
            lines.append(line)
            print(line)

            if status == "KILLED":
                killed += 1
            elif status == "TIMEOUT":
                timeouts += 1
            elif status == "SURVIVED":
                survived += 1
                survivor_lines.append(line)
            else:
                errors += 1

        rate = compute_kill_rate(killed, timeouts, survived)
        summary = [
            (
                f"Killed: {killed}, Timeouts: {timeouts}, "
                f"Survived: {survived}, Errors: {errors}"
            ),
            f"Kill rate: {rate:.1%}",
        ]
        if survivor_lines:
            summary.append("Survivors:")
            summary.extend(survivor_lines)
            summary.append(
                "Review each survivor: it is either a gap in the tests "
                "or an equivalent change that cannot matter."
            )

        for s in summary:
            print(s)

        out_report.write_text("\n".join(lines + summary) + "\n", encoding="utf-8")
        return 0 if rate >= min_kill_rate else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run AST mutation smoke testing on OriginTrace core."
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root.",
    )
    parser.add_argument("--max", type=int, default=30, dest="max_mutants")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--min-kill-rate", type=float, default=0.8)
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--targets", nargs="+", default=list(DEFAULT_TARGETS))
    parser.add_argument("--report", default=None)
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    report_path = Path(args.report) if args.report else root / "mutation-report.txt"
    return run_mutation_smoke(
        root=root,
        targets=args.targets,
        max_mutants=args.max_mutants,
        seed=args.seed,
        min_kill_rate=args.min_kill_rate,
        timeout=args.timeout,
        report_path=report_path,
        list_only=args.list,
    )


if __name__ == "__main__":
    raise SystemExit(main())
