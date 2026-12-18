"""Static checks on Dockerfile, .dockerignore, docker-compose, and deployment docs."""

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_dockerfile_dockerignore_compose_healthcheck_and_docs() -> None:
    """Verify Docker hardening, pins, exclusions, and deployment docs."""
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [
        line.strip()
        for line in dockerfile.splitlines()
        if line.strip().upper().startswith("FROM ")
    ]
    assert len(from_lines) == 2
    for line in from_lines:
        image_ref = line.split()[1]
        assert ":" in image_ref
        assert not image_ref.endswith(":latest")

    user_match = re.search(r"(?m)^USER\s+(\d+)\s*$", dockerfile)
    assert user_match is not None
    assert int(user_match.group(1)) != 0
    assert "HEALTHCHECK" in dockerfile
    assert "EXPOSE 8000" in dockerfile
    assert "npm ci" in dockerfile
    assert "pip install ." in dockerfile
    copy_lines = [
        line.strip()
        for line in dockerfile.splitlines()
        if line.strip().upper().startswith("COPY ")
    ]
    for copy_line in copy_lines:
        for forbidden_copy in (".env", "keys", ".pem"):
            assert forbidden_copy not in copy_line
    for forbidden in ("curl", "wget", "chmod 777"):
        assert forbidden not in dockerfile

    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".git", ".venv", "node_modules", "keys", ".env", "*.db", "*.pem"):
        assert pattern in dockerignore

    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "127.0.0.1:8000:8000" in compose
    assert "read_only: true" in compose
    assert "ALL" in compose
    assert "no-new-privileges:true" in compose
    assert "origintrace-data:" in compose
    for secret_word in ("PRIVATE KEY", "password:", "secret:"):
        assert secret_word not in compose

    hc_tree = ast.parse(
        (ROOT / "docker" / "healthcheck.py").read_text(encoding="utf-8")
    )
    imported: set[str] = set()
    for node in ast.walk(hc_tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {"json", "sys", "urllib"}

    deploy_doc = (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    for env_var in (
        "ORIGINTRACE_AUTO_KEYGEN",
        "ORIGINTRACE_HSTS",
        "ORIGINTRACE_PUBLIC_REGISTRANT",
        "ORIGINTRACE_TOKEN_TTL_HOURS",
        "MAX_UPLOAD_MB",
    ):
        assert env_var in deploy_doc
    deploy_lower = deploy_doc.lower()
    assert "https" in deploy_lower
    assert "backup" in deploy_lower or "back up" in deploy_lower
    assert "single instance" in deploy_lower
