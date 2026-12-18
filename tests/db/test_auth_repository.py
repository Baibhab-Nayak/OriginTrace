"""Tests for migration 0002 and the auth token repository."""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from PIL import Image
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key
from origintrace.db import auth_repository, migrate, repository
from origintrace.db.models import AuthToken, Base
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)

MIGRATION_0002_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "src"
    / "origintrace"
    / "db"
    / "migrations"
    / "versions"
    / "0002_auth_tokens.py"
)


def _sqlite_url(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


def test_migration_0002_upgrade_downgrade_and_data_preservation(
    tmp_path: Path,
) -> None:
    """Verify 0002 upgrade, data preservation from 0001, downgrade, and metadata."""
    db_url = _sqlite_url(tmp_path / "mig02.db")
    cfg = migrate.get_alembic_config(db_url)

    command.upgrade(cfg, "0001")
    assert migrate.current_revision(db_url) == "0001"

    img = tmp_path / "img.png"
    Image.new("RGB", (16, 16)).save(img, format="PNG")
    env = create_signed_record(img, generate_private_key(), "alice")

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as s:
        uid = repository.create_user(s, "alice@example.com", "pw")
        rec_id = repository.save_envelope(s, uid, env)
    engine.dispose()

    migrate.upgrade_to_head(db_url)
    assert migrate.current_revision(db_url) == "0002"

    engine2 = create_db_engine(db_url)
    tables = set(inspect(engine2).get_table_names())
    assert tables == {
        "users",
        "signing_keys",
        "records",
        "verification_logs",
        "auth_tokens",
        "alembic_version",
    }
    with engine2.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        assert repository.get_envelope(s, rec_id) == env
    engine2.dispose()

    command.downgrade(cfg, "0001")
    assert migrate.current_revision(db_url) == "0001"
    engine3 = create_db_engine(db_url)
    assert "auth_tokens" not in set(inspect(engine3).get_table_names())
    factory3 = make_session_factory(engine3)
    with session_scope(factory3) as s:
        assert repository.get_envelope(s, rec_id) == env
    engine3.dispose()

    source = MIGRATION_0002_PATH.read_text(encoding="utf-8")
    assert "import origintrace" not in source
    assert "from origintrace" not in source


def test_auth_repository_lifecycle_and_constraints(tmp_path: Path) -> None:
    """Verify token CRUD, FK/unique enforcement, expiry, revoke, and secrecy."""
    db_url = _sqlite_url(tmp_path / "auth.db")
    migrate.upgrade_to_head(db_url)
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    t_now = datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc)
    now_str = auth_repository.utc_str(t_now)
    future_str = auth_repository.utc_str(t_now + timedelta(hours=2))
    past_str = auth_repository.utc_str(t_now - timedelta(hours=1))

    raw_token = secrets.token_urlsafe(32)
    tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    other_hash = hashlib.sha256(b"other-token").hexdigest()
    exp_hash = hashlib.sha256(b"expired-token").hexdigest()

    with session_scope(factory) as s:
        uid = repository.create_user(s, "alice@example.com", "pw")
        uid2 = repository.create_user(s, "bob@example.com", "pw")
        tid = auth_repository.create_token(s, uid, tok_hash, future_str)
        assert isinstance(tid, int)

        user_info = auth_repository.get_token_user(s, tok_hash, now_str)
        assert user_info == {
            "token_id": tid,
            "user_id": uid,
            "email": "alice@example.com",
        }
        assert auth_repository.get_token_user(s, other_hash, now_str) is None

    # FK & unique enforcement at model level
    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                AuthToken(
                    user_id=9999, token_hash=other_hash, expires_at=future_str
                )
            )

    with pytest.raises(repository.UserNotFoundError):
        with session_scope(factory) as s:
            auth_repository.create_token(s, 9999, other_hash, future_str)

    with pytest.raises(ValueError):
        with session_scope(factory) as s:
            auth_repository.create_token(s, uid, tok_hash, future_str)

    for bad_hash in ("short", "A" * 64, "z" * 64):
        with pytest.raises(ValueError):
            with session_scope(factory) as s:
                auth_repository.create_token(s, uid, bad_hash, future_str)

    with pytest.raises(ValueError):
        with session_scope(factory) as s:
            auth_repository.create_token(s, uid, other_hash, "2026-12-15")

    with session_scope(factory) as s:
        auth_repository.create_token(s, uid, exp_hash, past_str)
        assert auth_repository.get_token_user(s, exp_hash, now_str) is None

        assert auth_repository.revoke_token(s, tok_hash, now_str) is True
        assert auth_repository.revoke_token(s, tok_hash, now_str) is False
        assert auth_repository.get_token_user(s, tok_hash, now_str) is None

        auth_repository.create_token(
            s, uid2, hashlib.sha256(b"u2a").hexdigest(), future_str
        )
        auth_repository.create_token(
            s, uid2, hashlib.sha256(b"u2b").hexdigest(), future_str
        )
        assert auth_repository.revoke_all_tokens_for_user(s, uid2, now_str) == 2

        deleted = auth_repository.delete_expired_tokens(s, uid, now_str)
        assert deleted == 1

        rows = s.execute(text("SELECT * FROM auth_tokens")).fetchall()
        assert raw_token not in str(rows)

    engine.dispose()
