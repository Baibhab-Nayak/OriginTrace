"""Tests for `origintrace prune` retention command."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import func, select

from origintrace import audit, cli, keymanager, ops_cli, service
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import auth_repository, migrate, repository
from origintrace.db.models import (
    AuthToken,
    ProvenanceRecord,
    SigningKey,
    User,
    VerificationLog,
)
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_prune_dry_run_apply_and_validation(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    db_file = tmp_path / "prune.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)
    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    img = tmp_path / "p.png"
    Image.new("RGB", (16, 16), color=(1, 2, 3)).save(img, format="PNG")

    now = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        signer = keymanager.load_signer(session)
        uid = repository.create_user(session, "p@example.com", "hash")
        service.register_file(session, signer, uid, img, "PruneUser")
        # 1 expired, 1 revoked, 1 active token
        auth_repository.create_token(
            session, uid, "a" * 64, auth_repository.utc_str(now - timedelta(hours=1))
        )
        auth_repository.create_token(
            session, uid, "b" * 64, auth_repository.utc_str(now + timedelta(hours=5))
        )
        auth_repository.revoke_token(
            session, "b" * 64, auth_repository.utc_str(now - timedelta(minutes=5))
        )
        auth_repository.create_token(
            session, uid, "c" * 64, auth_repository.utc_str(now + timedelta(hours=5))
        )
        # 1 old log, 1 recent log
        session.add(
            VerificationLog(
                submitted_sha256="d" * 64,
                matched_record_id=None,
                outcome="no_match",
                created_at=auth_repository.utc_str(now - timedelta(days=40)),
            )
        )
        session.add(
            VerificationLog(
                submitted_sha256="e" * 64,
                matched_record_id=None,
                outcome="no_match",
                created_at=auth_repository.utc_str(now - timedelta(days=2)),
            )
        )

    # Dry-run changes nothing
    with session_scope(factory) as session:
        dry = ops_cli.prune(session, now, tokens=True, log_days=30, apply=False)
        assert dry == {"tokens": 2, "logs": 1}
        assert session.scalar(select(func.count()).select_from(AuthToken)) == 3
        assert session.scalar(select(func.count()).select_from(VerificationLog)) == 2

    # Apply deletes exact rows and preserves records/users/keys
    with session_scope(factory) as session:
        applied = ops_cli.prune(session, now, tokens=True, log_days=30, apply=True)
        assert applied == {"tokens": 2, "logs": 1}
        assert session.scalar(select(func.count()).select_from(AuthToken)) == 1
        assert session.scalar(select(func.count()).select_from(VerificationLog)) == 1
        assert session.scalar(select(func.count()).select_from(ProvenanceRecord)) == 1
        assert session.scalar(select(func.count()).select_from(User)) == 1
        assert session.scalar(select(func.count()).select_from(SigningKey)) == 1
        assert audit.audit_database(session).ok is True

    with session_scope(factory) as session:
        with pytest.raises(ValueError):
            ops_cli.prune(session, now, tokens=False, log_days=None, apply=False)
        with pytest.raises(ValueError):
            ops_cli.prune(session, now, tokens=False, log_days=0, apply=False)
        with pytest.raises(ValueError):
            ops_cli.prune(session, now, tokens=False, log_days=3651, apply=False)

    engine.dispose()

    # CLI validation errors exit 3
    assert cli.main(["prune"]) == 3
    capsys.readouterr()
    assert cli.main(["prune", "--logs-older-than", "0"]) == 3
    capsys.readouterr()
    assert cli.main(["prune", "--tokens"]) == 0
    out = capsys.readouterr().out
    assert "Mode: dry-run" in out
