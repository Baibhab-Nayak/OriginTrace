"""Tests for scripts/mutation_smoke.py."""

import subprocess
import sys
from pathlib import Path

from scripts import mutation_smoke


def test_mutant_generation_and_sampling() -> None:
    src = '''"""Module docstring."""

__all__ = ["check"]

def check(x: int, flag: bool) -> bool:
    """Docstring."""
    msg: str = "hello"
    label = f"val={x}"
    if not flag and x >= 18:
        return True
    if x == 0:
        raise ValueError("bad")
    return False
'''
    mutants = mutation_smoke.generate_mutants_for_source("m.py", src)
    assert mutants
    ops = {m.operator for m in mutants}
    assert {
        "CmpFlip",
        "BoolFlip",
        "ConstFlip",
        "NotRemove",
        "RaiseToPass",
        "IntShift",
    } <= ops
    for m in mutants:
        compile(m.mutated_source, "m.py", "exec")
        assert '"""Module docstring."""' in m.mutated_source
        assert "'hello'" in m.mutated_source or '"hello"' in m.mutated_source

    mutants_a = mutation_smoke.generate_mutants_for_source("a.py", src)
    mutants_b = mutation_smoke.generate_mutants_for_source("b.py", src)
    s1 = mutation_smoke.sample_mutants(
        {"a.py": mutants_a, "b.py": mutants_b}, 4, seed=7
    )
    s2 = mutation_smoke.sample_mutants(
        {"a.py": mutants_a, "b.py": mutants_b}, 4, seed=7
    )
    assert [m.mutated_source for m in s1] == [m.mutated_source for m in s2]
    assert {"a.py", "b.py"} <= {m.rel_path for m in s1}


def test_classification_and_kill_rate() -> None:
    assert mutation_smoke.classify_outcome(1, False) == "KILLED"
    assert mutation_smoke.classify_outcome(0, False) == "SURVIVED"
    assert mutation_smoke.classify_outcome(None, True) == "TIMEOUT"
    assert mutation_smoke.classify_outcome(2, False) == "ERROR"
    assert mutation_smoke.compute_kill_rate(3, 1, 1) == 0.8


def test_integration_on_tiny_project_and_shadow_abort(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    (proj / "src" / "origintrace").mkdir(parents=True)
    (proj / "tests" / "core").mkdir(parents=True)
    (proj / "src" / "origintrace" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "src" / "origintrace" / "mod.py").write_text(
        "def is_adult(age: int) -> bool:\n" "    return age >= 18\n",
        encoding="utf-8",
    )
    (proj / "tests" / "core" / "test_mod.py").write_text(
        "from origintrace.mod import is_adult\n"
        "def test_adult():\n"
        "    assert is_adult(18) is True\n"
        "    assert is_adult(17) is False\n",
        encoding="utf-8",
    )

    script = Path(__file__).resolve().parent.parent / "scripts" / "mutation_smoke.py"
    report = tmp_path / "report.txt"
    proc = subprocess.run(
        [
            sys.executable,
            str(script),
            "--root",
            str(proj),
            "--targets",
            "src/origintrace/mod.py",
            "--max",
            "5",
            "--report",
            str(report),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert report.is_file()
    assert "KILLED" in report.read_text(encoding="utf-8")


def test_list_does_not_modify_repo() -> None:
    root = Path(__file__).resolve().parent.parent
    target = root / "src" / "origintrace" / "core" / "hashing.py"
    before = target.read_bytes()
    rc = mutation_smoke.main(["--list", "--max", "6"])
    assert rc == 0
    assert target.read_bytes() == before
