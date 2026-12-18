"""Tests for scripts/security_lint.py."""

from pathlib import Path

from scripts import security_lint


def test_all_security_lint_rules_trigger_and_suppress() -> None:
    samples = [
        ("src/origintrace/x.py", "eval(user_input)", "eval-exec-compile"),
        ("src/origintrace/x.py", "import pickle", "unsafe-deserialization"),
        ("src/origintrace/x.py", "subprocess.run('x', shell=True)", "shell-true"),
        ("src/origintrace/x.py", "os.system('x')", "os-system"),
        ("src/origintrace/x.py", "hashlib.md5(b'a')", "weak-hash"),
        ("src/origintrace/x.py", "import random", "non-crypto-random"),
        ("src/origintrace/x.py", "yaml.load(data)", "unsafe-yaml"),
        ("src/origintrace/x.py", "assert x == 1", "assert-in-src"),
        ("src/origintrace/x.py", "try:\n  a()\nexcept:\n  pass", "broad-except"),
        (
            "src/origintrace/x.py",
            "try:\n  a()\nexcept Exception:\n  pass",
            "broad-except",
        ),
        (
            "src/origintrace/x.py",
            "requests.get(u, verify=False)",
            "tls-verify-disabled",
        ),
        ("src/origintrace/x.py", "tempfile.mktemp()", "unsafe-mktemp"),
        ("src/origintrace/x.py", "HOST = '0.0.0.0'", "bind-all-interfaces"),
        ("src/origintrace/x.py", "print('hi')", "disallowed-print"),
        ("src/origintrace/x.py", "__import__('os')", "dynamic-import"),
        ("src/origintrace/x.py", "conn.execute(f'SELECT {x}')", "sql-injection"),
    ]
    for path, code, expected_rule in samples:
        found = security_lint.lint_source(path, code)
        assert any(f.rule == expected_rule for f in found), (path, code, found)

        # Suppression marker works
        lines = code.splitlines()
        suppressed = "\n".join(f"{ln}  # lint: allow {expected_rule}" for ln in lines)
        assert security_lint.lint_source(path, suppressed) == []


def test_real_repository_passes_security_lint() -> None:
    root = Path(__file__).resolve().parent.parent
    findings = security_lint.scan_repo(root)
    assert findings == [], findings
    assert security_lint.main(["--root", str(root)]) == 0
