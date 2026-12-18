"""Tests for Alembic migrations and programmatic migration helpers."""

from pathlib import Path

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from PIL import Image
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key, public_key_to_pem
from origintrace.core.verify import OUTCOME_EXACT_MATCH, verify_hash_against_envelope
from origintrace.db import migrate, repository
from origintrace.db.models import (
    Base,
    ProvenanceRecord,
    SigningKey,
    User,
    VerificationLog,
)
from origintrace.db.session import (
    create_all_tables,
    create_db_engine,
    make_session_factory,
    session_scope,
)

MIGRATION_0001_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "src"
    / "origintrace"
    / "db"
    / "migrations"
    / "versions"
    / "0001_initial_schema.py"
)


def _sqlite_url(path: Path) -> str:
    return f"sqlite:///{path.as_posix()}"


def _make_png(path: Path) -> Path:
    Image.new("RGB", (16, 16), color=(10, 20, 30)).save(path, format="PNG")
    return path


def test_upgrade_downgrade_and_schema_matches_models(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify upgrade_to_head, compare_metadata, idempotency, and downgrade."""
    db_url = _sqlite_url(tmp_path / "mig.db")

    assert migrate.current_revision(db_url) is None
    migrate.upgrade_to_head(db_url)
    assert migrate.current_revision(db_url) == "0002"

    captured = capsys.readouterr()
    assert db_url not in captured.out
    assert db_url not in captured.err

    engine = create_db_engine(db_url)
    tables = set(inspect(engine).get_table_names())
    assert tables == {
        "users",
        "signing_keys",
        "records",
        "verification_logs",
        "auth_tokens",
        "alembic_version",
    }

    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        diffs = compare_metadata(ctx, Base.metadata)
        assert diffs == []
    engine.dispose()

    migrate.upgrade_to_head(db_url)
    assert migrate.current_revision(db_url) == "0002"

    migrate.downgrade_to_base(db_url)
    assert migrate.current_revision(db_url) is None
    engine = create_db_engine(db_url)
    remaining = set(inspect(engine).get_table_names()) - {"alembic_version"}
    assert remaining == set()
    engine.dispose()

    migrate.upgrade_to_head(db_url)
    assert migrate.current_revision(db_url) == "0002"


def test_migrated_database_constraints_and_repository_e2e(
    tmp_path: Path,
) -> None:
    """Verify FKs, unique/check constraints, repository, and data survival."""
    db_url = _sqlite_url(tmp_path / "e2e.db")
    migrate.upgrade_to_head(db_url)

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)

    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                ProvenanceRecord(
                    record_id="rec-fk-fail",
                    user_id=999,
                    file_sha256="a" * 64,
                    record_json="{}",
                    record_hash="b" * 64,
                    signature="sig",
                    public_key_id="0" * 16,
                )
            )

    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                SigningKey(
                    key_id="0" * 16,
                    public_key_pem="pem",
                    status="bad",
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

    img = _make_png(tmp_path / "img.png")
    key = generate_private_key()
    env = create_signed_record(img, key, "alice")
    rec_id = env["record"]["record_id"]

    with session_scope(factory) as s:
        uid = repository.create_user(s, "alice@example.com", "pw")
        repository.add_signing_key(
            s,
            env["public_key_id"],
            public_key_to_pem(key.public_key()).decode("utf-8"),
        )
        repository.save_envelope(s, uid, env)

    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(
                ProvenanceRecord(
                    record_id="rec-dup-user-file",
                    user_id=uid,
                    file_sha256=env["record"]["file_sha256"],
                    record_json="{}",
                    record_hash="b" * 64,
                    signature="sig",
                    public_key_id=env["public_key_id"],
                )
            )

    with session_scope(factory) as s:
        loaded = repository.get_envelope(s, rec_id)
        assert loaded == env
        res = verify_hash_against_envelope(
            env["record"]["file_sha256"], loaded, key.public_key()
        )
        assert res.outcome == OUTCOME_EXACT_MATCH

    engine.dispose()

    migrate.upgrade_to_head(db_url)
    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        assert repository.get_envelope(s, rec_id) == env
    engine2.dispose()


def test_untracked_database_raises_migration_error(tmp_path: Path) -> None:
    """Verify create_all_tables DB without alembic_version raises MigrationError."""
    db_url = _sqlite_url(tmp_path / "untracked.db")
    engine = create_db_engine(db_url)
    create_all_tables(engine)
    factory = make_session_factory(engine)
    with session_scope(factory) as s:
        s.add(User(email="keep@example.com", password_hash="h"))
    engine.dispose()

    with pytest.raises(migrate.MigrationError):
        migrate.upgrade_to_head(db_url)

    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        emails = s.scalars(select(User.email)).all()
        assert emails == ["keep@example.com"]
    engine2.dispose()


def test_cwd_independence_env_var_and_self_contained_migration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify chdir independence, DATABASE_URL usage, and no origintrace import."""
    monkeypatch.chdir(tmp_path)
    cfg = migrate.get_alembic_config()
    assert Path(cfg.get_main_option("script_location") or "").is_dir()

    db_url = _sqlite_url(tmp_path / "env_mig.db")
    monkeypatch.setenv("DATABASE_URL", db_url)
    migrate.upgrade_to_head()
    assert migrate.current_revision() == "0002"

    source = MIGRATION_0001_PATH.read_text(encoding="utf-8")
    assert "import origintrace" not in source
    assert "from origintrace" not in source
    # Ensure alembic_version is not manipulated directly by migration script
    assert "alembic_version" not in source
    _ = text("SELECT 1")
