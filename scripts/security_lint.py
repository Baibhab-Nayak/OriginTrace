"""AST-based static security linter for OriginTrace."""

import argparse
import ast
import json
import sys
from dataclasses import dataclass
from pathlib import Path

_PRINT_ALLOWED = frozenset(
    {
        "src/origintrace/cli.py",
        "src/origintrace/ops_cli.py",
        "src/origintrace/serve.py",
    }
)
_UNSAFE_SERIAL_MODULES = frozenset({"pickle", "marshal", "shelve"})
_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_call", "check_output"})


@dataclass(frozen=True)
class LintFinding:
    """Single security-lint finding."""

    path: str
    line: int
    rule: str


def _is_constant_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return False


def lint_source(rel_posix: str, source: str) -> list[LintFinding]:
    """Lint a single Python source string and return findings."""
    tree = ast.parse(source, filename=rel_posix)
    lines = source.splitlines()
    findings: list[LintFinding] = []

    is_src = rel_posix.startswith("src/")
    is_core_pkg = rel_posix.startswith("src/origintrace/")
    allow_print = rel_posix.startswith("scripts/") or rel_posix in _PRINT_ALLOWED
    allow_bind_all = rel_posix.endswith("serve.py") or rel_posix.startswith("docs/")

    def _add(lineno: int, rule: str) -> None:
        if 1 <= lineno <= len(lines):
            if f"# lint: allow {rule}" in lines[lineno - 1]:
                return
        findings.append(LintFinding(path=rel_posix, line=lineno, rule=rule))

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)

        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in _UNSAFE_SERIAL_MODULES:
                    _add(lineno, "unsafe-deserialization")
                if is_core_pkg and top == "random":
                    _add(lineno, "non-crypto-random")

        elif isinstance(node, ast.ImportFrom):
            mod = (node.module or "").split(".")[0]
            if mod in _UNSAFE_SERIAL_MODULES:
                _add(lineno, "unsafe-deserialization")
            if is_core_pkg and mod == "random":
                _add(lineno, "non-crypto-random")

        elif isinstance(node, ast.Assert) and is_src:
            _add(lineno, "assert-in-src")

        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                _add(lineno, "broad-except")
            elif (
                isinstance(node.type, ast.Name)
                and node.type.id == "Exception"
                and len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
                and rel_posix != "src/origintrace/security.py"
            ):
                _add(lineno, "broad-except")

        elif (
            isinstance(node, ast.Constant)
            and node.value == "0.0.0.0"  # lint: allow bind-all-interfaces
            and not allow_bind_all
        ):
            _add(lineno, "bind-all-interfaces")

        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                if func.id in {"eval", "exec", "compile"}:
                    if not node.args or not _is_constant_str(node.args[0]):
                        _add(lineno, "eval-exec-compile")
                elif func.id == "__import__":
                    _add(lineno, "dynamic-import")
                elif func.id == "print" and not allow_print:
                    _add(lineno, "disallowed-print")
                elif (
                    func.id == "text"
                    and node.args
                    and _is_dynamic_sql_arg(node.args[0])
                ):
                    _add(lineno, "sql-injection")

            elif isinstance(func, ast.Attribute):
                attr = func.attr
                owner = func.value
                if isinstance(owner, ast.Name):
                    if owner.id == "os" and attr == "system":
                        _add(lineno, "os-system")
                    elif owner.id == "subprocess" and attr in _SUBPROCESS_FUNCS:
                        for kw in node.keywords:
                            if (
                                kw.arg == "shell"
                                and isinstance(kw.value, ast.Constant)
                                and kw.value.value is True
                            ):
                                _add(lineno, "shell-true")
                    elif owner.id == "hashlib":
                        if attr in {"md5", "sha1"}:
                            _add(lineno, "weak-hash")
                        elif (
                            attr == "new"
                            and node.args
                            and isinstance(node.args[0], ast.Constant)
                            and str(node.args[0].value).lower() in {"md5", "sha1"}
                        ):
                            _add(lineno, "weak-hash")
                    elif owner.id == "yaml" and attr == "load":
                        _add(lineno, "unsafe-yaml")
                    elif owner.id == "tempfile" and attr == "mktemp":
                        _add(lineno, "unsafe-mktemp")

                if (
                    attr == "execute"
                    and node.args
                    and _is_dynamic_sql_arg(node.args[0])
                ):
                    _add(lineno, "sql-injection")

            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                ):
                    _add(lineno, "tls-verify-disabled")

    findings.sort(key=lambda f: (f.path, f.line, f.rule))
    return findings


def scan_repo(root: Path) -> list[LintFinding]:
    """Scan all Python files under src/ and scripts/."""
    results: list[LintFinding] = []
    for folder_name in ("src", "scripts"):
        folder = root / folder_name
        if not folder.is_dir():
            continue
        for py_file in sorted(folder.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            rel = py_file.relative_to(root).as_posix()
            src = py_file.read_text(encoding="utf-8")
            results.extend(lint_source(rel, src))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OriginTrace AST security linter.")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root.",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print("Error: Root directory does not exist.", file=sys.stderr)
        return 3

    try:
        findings = scan_repo(root)
    except (OSError, SyntaxError) as exc:
        print(f"Error: Security lint failed: {exc}", file=sys.stderr)
        return 3

    if args.json:
        print(
            json.dumps(
                {
                    "findings": [
                        {"path": f.path, "line": f.line, "rule": f.rule}
                        for f in findings
                    ]
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: {f.rule}")

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
