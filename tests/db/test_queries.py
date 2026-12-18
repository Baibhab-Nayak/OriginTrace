"""Tests for read-only database query helpers."""

from pathlib import Path

import pytest
from PIL import Image

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key
from origintrace.db import migrate, queries, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)

EXPECTED_SUMMARY_KEYS = {
    "record_id",
    "file_sha256",
    "relationship",
    "registered_by",
    "registered_at",
    "parent_record_id",
    "mime_type",
    "created_at",
}


def _make_png(path: Path, color: tuple[int, int, int]) -> Path:
    Image.new("RGB", (16, 16), color=color).save(path, format="PNG")
    return path


def test_queries_owner_count_and_pagination(tmp_path: Path) -> None:
    """Verify owner lookup, user count, newest-first summaries, and validation."""
    db_url = f"sqlite:///{(tmp_path / 'queries.db').as_posix()}"
    migrate.upgrade_to_head(db_url)
    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    key = generate_private_key()

    img1 = _make_png(tmp_path / "1.png", (1, 1, 1))
    img2 = _make_png(tmp_path / "2.png", (2, 2, 2))
    img3 = _make_png(tmp_path / "3.png", (3, 3, 3))

    env1 = create_signed_record(
        img1, key, "alice", record_id="00000000-0000-4000-8000-000000000001"
    )
    env2 = create_signed_record(
        img2,
        key,
        "alice",
        relationship="edit",
        parent_envelope=env1,
        record_id="00000000-0000-4000-8000-000000000002",
    )
    env3 = create_signed_record(
        img3, key, "bob", record_id="00000000-0000-4000-8000-000000000003"
    )

    with session_scope(factory) as s:
        u1 = repository.create_user(s, "u1@example.com", "pw")
        u2 = repository.create_user(s, "u2@example.com", "pw")
        repository.save_envelope(s, u1, env1)
        repository.save_envelope(s, u1, env2)
        repository.save_envelope(s, u2, env3)

        assert queries.get_record_owner(s, env1["record"]["record_id"]) == u1
        assert queries.get_record_owner(s, env3["record"]["record_id"]) == u2
        assert queries.get_record_owner(s, "unknown-id") is None

        assert queries.count_records_for_user(s, u1) == 2
        assert queries.count_records_for_user(s, u2) == 1

        summaries = queries.list_record_summaries(s, u1, limit=10, offset=0)
        assert len(summaries) == 2
        assert [item["record_id"] for item in summaries] == [
            env2["record"]["record_id"],
            env1["record"]["record_id"],
        ]
        for item in summaries:
            assert set(item.keys()) == EXPECTED_SUMMARY_KEYS
            assert "signature" not in item

        page = queries.list_record_summaries(s, u1, limit=1, offset=1)
        assert len(page) == 1
        assert page[0]["record_id"] == env1["record"]["record_id"]

        for bad_limit, bad_offset in ((0, 0), (101, 0), (10, -1)):
            with pytest.raises(ValueError):
                queries.list_record_summaries(s, u1, bad_limit, bad_offset)

    engine.dispose()
