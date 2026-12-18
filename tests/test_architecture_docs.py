"""Tests verifying architecture.md and threat-model.md content and accuracy."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARCH_PATH = ROOT / "docs" / "architecture.md"
THREAT_PATH = ROOT / "docs" / "threat-model.md"
CORE_DIR = ROOT / "src" / "origintrace" / "core"


def test_architecture_and_threat_model_docs() -> None:
    """Verify architecture.md and threat-model.md contain required facts."""
    arch_text = ARCH_PATH.read_text(encoding="utf-8")
    threat_text = THREAT_PATH.read_text(encoding="utf-8")

    for py_file in CORE_DIR.glob("*.py"):
        if py_file.name == "__init__.py":
            continue
        assert py_file.name in arch_text

    for required in ("Ed25519", "SHA-256", "retired key", "parent"):
        assert required in arch_text

    threat_lower = threat_text.lower()
    for phrase in (
        "declared",
        "does not detect",
        "https",
        "in-memory",
        "free-text",
        "not confirm",
        "decompression",
    ):
        assert phrase in threat_lower

    for forbidden in ("blockchain", "tamper-proof", "unforgeable"):
        assert forbidden not in arch_text.lower()
        assert forbidden not in threat_lower
