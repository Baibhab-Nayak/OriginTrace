"""Tests for docs/walkthrough.md, docs/REVIEW_GUIDE.md, and README links."""

import re
from pathlib import Path

import pytest

from origintrace import cli

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = ("tamper-proof", "unforgeable", "military-grade", "100%")
CRITICAL_MODULES = (
    "canonical.py",
    "signing.py",
    "records.py",
    "verify.py",
    "chain.py",
    "repository.py",
    "keymanager.py",
    "security.py",
    "deps.py",
    "routes_auth.py",
    "limits.py",
    "uploads.py",
    "routes_records.py",
    "routes_verify.py",
    "serve.py",
    "audit.py",
    "ops_cli.py",
)


def test_walkthrough_and_review_guide_paths_links_and_claims() -> None:
    walkthrough = (ROOT / "docs" / "walkthrough.md").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "REVIEW_GUIDE.md").read_text(encoding="utf-8")
    (ROOT / "README.md").read_text(encoding="utf-8")

    for text in (walkthrough, guide):
        lower = text.lower()
        assert "does not detect" in lower
        assert "not for evidentiary" in lower or "pre-release" in lower
        for word in FORBIDDEN:
            assert word not in lower

        for match in re.findall(
            r"`((?:src|scripts|docs|frontend|tests)/[^`\s]+)`", text
        ):
            assert (ROOT / match).exists(), f"Missing path referenced in docs: {match}"

    for mod in CRITICAL_MODULES:
        assert (
            mod in guide
        ), f"Missing security-critical module {mod} in REVIEW_GUIDE.md"

    # Relative markdown links in README.md, walkthrough.md, and REVIEW_GUIDE.md
    for doc_path in (
        ROOT / "README.md",
        ROOT / "docs" / "walkthrough.md",
        ROOT / "docs" / "REVIEW_GUIDE.md",
    ):
        doc_text = doc_path.read_text(encoding="utf-8")
        for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", doc_text):
            if target.startswith(("http://", "https://", "#")):
                continue
            resolved = (doc_path.parent / target).resolve()
            assert resolved.exists(), f"Broken link {target} in {doc_path.name}"


def test_walkthrough_cli_subcommands_exist(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    help_text = capsys.readouterr().out

    walkthrough = (ROOT / "docs" / "walkthrough.md").read_text(encoding="utf-8")
    cmds = re.findall(
        r"(?:python -m origintrace|origintrace)\s+([a-z][a-z0-9-]*)",
        walkthrough,
    )
    assert cmds
    for subcmd in cmds:
        assert subcmd in help_text, f"Unknown CLI subcommand in walkthrough: {subcmd}"


def test_docs_cover_new_commands_endpoints_and_no_forbidden_claims() -> None:
    deploy = (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    api_doc = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    threat = (ROOT / "docs" / "threat-model.md").read_text(encoding="utf-8")

    for cmd in ("doctor", "keys list", "keys rotate", "prune"):
        assert cmd in deploy
    for ep in (
        "/auth/password",
        "/auth/logout-all",
        "/health/ready",
        "/records/{record_id}/bundle",
        "/me/records",
    ):
        assert ep in api_doc
    assert "logout-all" in threat

    for doc_path in (ROOT / "docs").glob("*.md"):
        lower = doc_path.read_text(encoding="utf-8").lower()
        for word in FORBIDDEN:
            assert word not in lower, f"Forbidden word {word!r} in {doc_path.name}"
