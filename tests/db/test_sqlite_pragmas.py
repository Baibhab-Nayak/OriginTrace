"""Tests for SQLite pragmas and concurrent file-backed registrations."""

import threading
from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import func, select, text

from origintrace import keymanager, service
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.models import ProvenanceRecord
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_sqlite_pragmas_file_memory_and_env(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "pragmas.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        with engine.connect() as conn:
            assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
            assert conn.execute(text("PRAGMA busy_timeout")).scalar_one() == 5000
            assert (
                str(conn.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
                == "wal"
            )
    finally:
        engine.dispose()

    mem_engine = create_db_engine("sqlite:///:memory:")
    try:
        with mem_engine.connect() as conn:
            assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
            assert conn.execute(text("PRAGMA busy_timeout")).scalar_one() == 5000
            assert (
                str(conn.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
                != "wal"
            )
    finally:
        mem_engine.dispose()

    monkeypatch.setenv("ORIGINTRACE_SQLITE_WAL", "false")
    no_wal_file = tmp_path / "no_wal.db"
    no_wal_engine = create_db_engine(f"sqlite:///{no_wal_file.as_posix()}")
    try:
        with no_wal_engine.connect() as conn:
            assert (
                str(conn.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
                == "delete"
            )
    finally:
        no_wal_engine.dispose()

    monkeypatch.setenv("ORIGINTRACE_SQLITE_WAL", "maybe")
    with pytest.raises(ValueError):
        create_db_engine(f"sqlite:///{no_wal_file.as_posix()}")


def test_concurrent_file_registrations(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "concurrent.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    migrate.upgrade_to_head(db_url)

    key_path = tmp_path / "signing.pem"
    write_private_key_file(key_path, generate_private_key())
    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        user_id = repository.create_user(session, "threads@example.com", "hash")
        keymanager.load_signer(session)

    errors: list[Exception] = []
    barrier = threading.Barrier(8)

    def _worker(idx: int) -> None:
        img = tmp_path / f"img_{idx}.png"
        Image.new("RGB", (16, 16), color=(idx * 20, 10, 10)).save(img, format="PNG")
        try:
            barrier.wait(timeout=10)
            with session_scope(factory) as session:
                signer = keymanager.load_signer(session)
                service.register_file(session, signer, user_id, img, f"User {idx}")
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert errors == []
    with session_scope(factory) as session:
        count = session.scalar(select(func.count()).select_from(ProvenanceRecord))
        assert count == 8
    engine.dispose()
