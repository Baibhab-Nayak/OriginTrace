"""Tests for SQLAlchemy ORM models, engine setup, and session_scope."""

from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key
from origintrace.db import session as db_session
from origintrace.db.models import ProvenanceRecord, SigningKey, User, VerificationLog
from origintrace.db.session import (
    create_all_tables,
    create_db_engine,
    get_database_url,
    make_session_factory,
    session_scope,
)


def _make_png(path: Path) -> Path:
    Image.new("RGB", (16, 16), color=(10, 20, 30)).save(path, format="PNG")
    return path


def test_create_all_tables_creates_exactly_four_tables(tmp_path: Path) -> None:
    """Verify create_all_tables creates users, signing_keys, records, verification_logs."""
    db_file = tmp_path / "models.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    create_all_tables(engine)

    inspector = inspect(engine)
    assert set(inspector.get_table_names()) == {
        "users",
        "signing_keys",
        "records",
        "verification_logs",
        "auth_tokens",
    }
    engine.dispose()


def test_foreign_keys_enforced_and_unique_user_file_hash(tmp_path: Path) -> None:
    """Verify FK enforcement and unique (user_id, file_sha256) at model level."""
    db_file = tmp_path / "fk.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    img = _make_png(tmp_path / "img.png")
    key = generate_private_key()
    env = create_signed_record(img, key, "alice")
    rec = env["record"]

    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                ProvenanceRecord(
                    record_id=rec["record_id"],
                    user_id=9999,
                    file_sha256=rec["file_sha256"],
                    record_json="{}",
                    record_hash=env["record_hash"],
                    signature=env["signature"],
                    public_key_id=env["public_key_id"],
                )
            )

    with session_scope(factory) as s:
        u = User(email="alice@example.com", password_hash="hash1")
        s.add(u)
        s.flush()
        user_id = u.id
        s.add(
            ProvenanceRecord(
                record_id=rec["record_id"],
                user_id=user_id,
                file_sha256=rec["file_sha256"],
                record_json="{}",
                record_hash=env["record_hash"],
                signature=env["signature"],
                public_key_id=env["public_key_id"],
            )
        )

    env2 = create_signed_record(img, key, "alice")
    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                ProvenanceRecord(
                    record_id=env2["record"]["record_id"],
                    user_id=user_id,
                    file_sha256=rec["file_sha256"],
                    record_json="{}",
                    record_hash=env2["record_hash"],
                    signature=env2["signature"],
                    public_key_id=env2["public_key_id"],
                )
            )
    engine.dispose()


def test_check_constraints_for_status_and_outcome(tmp_path: Path) -> None:
    """Verify CheckConstraints reject invalid signing_keys.status and outcome."""
    db_file = tmp_path / "checks.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                SigningKey(
                    key_id="0123456789abcdef",
                    public_key_pem="pem",
                    status="invalid",
                )
            )

    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                VerificationLog(
                    submitted_sha256="a" * 64,
                    matched_record_id=None,
                    outcome="bad_outcome",
                )
            )
    engine.dispose()


def test_get_database_url_reads_env_at_call_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify get_database_url reads DATABASE_URL dynamically at call time."""
    assert db_session is not None
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert get_database_url() == "sqlite:///./origintrace.db"

    monkeypatch.setenv("DATABASE_URL", "sqlite:///./custom.db")
    assert get_database_url() == "sqlite:///./custom.db"


def test_session_scope_commits_and_rolls_back(tmp_path: Path) -> None:
    """Verify session_scope commits on success and rolls back on exception."""
    db_file = tmp_path / "scope.db"
    engine = create_db_engine(f"sqlite:///{db_file}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        s.add(User(email="committed@example.com", password_hash="h1"))

    with pytest.raises(RuntimeError):
        with session_scope(factory) as s:
            s.add(User(email="rolledback@example.com", password_hash="h2"))
            raise RuntimeError("boom")

    with session_scope(factory) as s:
        emails = set(s.scalars(select(User.email)).all())
        assert emails == {"committed@example.com"}

    engine.dispose()
