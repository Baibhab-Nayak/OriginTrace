"""Database engine, session factory, and transaction scope helpers."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from origintrace.db.models import Base


def get_database_url() -> str:
    """Return the configured DATABASE_URL at call time, or the SQLite default."""
    return os.environ.get("DATABASE_URL") or "sqlite:///./origintrace.db"


def create_db_engine(url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine and enable SQLite foreign key enforcement."""
    target_url = url if url is not None else get_database_url()
    wal_raw = os.environ.get("ORIGINTRACE_SQLITE_WAL", "true").strip().lower()
    if wal_raw not in {"true", "false"}:
        raise ValueError("ORIGINTRACE_SQLITE_WAL must be 'true' or 'false'.")
    enable_wal = wal_raw == "true"

    engine = create_engine(target_url)

    if target_url.startswith("sqlite"):
        is_memory = (
            target_url == "sqlite://"
            or ":memory:" in target_url
            or "mode=memory" in target_url
        )

        @event.listens_for(engine, "connect")
        def _enable_sqlite_foreign_keys(
            dbapi_connection: Any, _connection_record: Any
        ) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            if enable_wal and not is_memory:
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a session factory with expire_on_commit disabled."""
    return sessionmaker(bind=engine, expire_on_commit=False)


def create_all_tables(engine: Engine) -> None:
    """Create all ORM tables (Alembic migrations will replace this later)."""
    Base.metadata.create_all(engine)


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Provide a transactional session scope that commits or rolls back."""
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
