"""Tests for the database repository layer."""

import copy
from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import func, inspect, select, text

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key, public_key_to_pem
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    verify_hash_against_envelope,
)
from origintrace.db.models import ProvenanceRecord
from origintrace.db.repository import (
    DuplicateRecordError,
    DuplicateUserError,
    InvalidEnvelopeError,
    KeyConflictError,
    ParentNotFoundError,
    UserNotFoundError,
    add_signing_key,
    create_user,
    find_envelopes_by_file_hash,
    get_envelope,
    get_password_hash,
    get_signing_key,
    get_user_by_email,
    list_envelopes_for_user,
    log_verification,
    retire_signing_key,
    save_envelope,
)
from origintrace.db.session import (
    create_all_tables,
    create_db_engine,
    make_session_factory,
    session_scope,
)


def _make_png(path: Path, color: tuple[int, int, int] = (1, 2, 3)) -> Path:
    Image.new("RGB", (20, 20), color=color).save(path, format="PNG")
    return path


def test_user_crud_and_email_validation(tmp_path: Path) -> None:
    """Verify user creation, email normalization, and password_hash privacy."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'repo.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    with session_scope(factory) as s:
        uid = create_user(s, "  Alice@Example.COM ", "stored-hash")
        assert isinstance(uid, int)

    with pytest.raises(DuplicateUserError):
        with session_scope(factory) as s:
            create_user(s, "alice@example.com", "another-hash")

    for bad_email in ("", "nope", "a@", "@b", "a@b@c"):
        with pytest.raises(ValueError):
            with session_scope(factory) as s:
                create_user(s, bad_email, "h")

    with session_scope(factory) as s:
        user_info = get_user_by_email(s, "ALICE@example.com")
        assert user_info is not None
        assert user_info["email"] == "alice@example.com"
        assert "password_hash" not in user_info
        assert get_password_hash(s, "alice@example.com") == "stored-hash"

    engine.dispose()


def test_signing_key_repository_operations(tmp_path: Path) -> None:
    """Verify add_signing_key idempotency, KeyConflictError, and retire."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'keys.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    pem_a = public_key_to_pem(generate_private_key().public_key()).decode("utf-8")
    pem_b = public_key_to_pem(generate_private_key().public_key()).decode("utf-8")
    kid = "0123456789abcdef"

    with session_scope(factory) as s:
        add_signing_key(s, kid, pem_a)
        add_signing_key(s, kid, pem_a)  # idempotent
        row = get_signing_key(s, kid)
        assert row is not None
        assert row["status"] == "active"

    with pytest.raises(KeyConflictError):
        with session_scope(factory) as s:
            add_signing_key(s, kid, pem_b)

    with pytest.raises(ValueError):
        with session_scope(factory) as s:
            add_signing_key(s, "fedcba9876543210", pem_b, status="bogus")

    with session_scope(factory) as s:
        assert retire_signing_key(s, kid) is True
        assert retire_signing_key(s, kid) is False
        assert retire_signing_key(s, "missing000000000") is False

    engine.dispose()


def test_save_get_persistence_and_stored_row_tampering(tmp_path: Path) -> None:
    """Verify round-trip persistence across engine disposal and tamper detection."""
    db_url = f"sqlite:///{tmp_path / 'persist.db'}"
    engine1 = create_db_engine(db_url)
    create_all_tables(engine1)
    factory1 = make_session_factory(engine1)

    img = _make_png(tmp_path / "photo.png")
    key = generate_private_key()
    envelope = create_signed_record(img, key, "alice")
    rec_id = envelope["record"]["record_id"]

    with session_scope(factory1) as s:
        uid = create_user(s, "alice@example.com", "pw")
        saved_id = save_envelope(s, uid, envelope)
        assert saved_id == rec_id
        loaded = get_envelope(s, rec_id)
        assert loaded == envelope

    engine1.dispose()

    engine2 = create_db_engine(db_url)
    factory2 = make_session_factory(engine2)
    with session_scope(factory2) as s:
        persisted = get_envelope(s, rec_id)
        assert persisted == envelope
        res = verify_hash_against_envelope(
            envelope["record"]["file_sha256"], persisted, key.public_key()
        )
        assert res.outcome == OUTCOME_EXACT_MATCH

        # Tamper stored record_json via raw SQL UPDATE
        tampered_json = persisted["record"].copy()
        tampered_json["registered_by"] = "mallory"
        import json

        s.execute(
            text(
                "UPDATE records SET record_json = :rj WHERE record_id = :rid"
            ),
            {"rj": json.dumps(tampered_json), "rid": rec_id},
        )

    with session_scope(factory2) as s:
        tampered_env = get_envelope(s, rec_id)
        res_tampered = verify_hash_against_envelope(
            envelope["record"]["file_sha256"], tampered_env, key.public_key()
        )
        assert res_tampered.outcome == OUTCOME_INSUFFICIENT

    engine2.dispose()


def test_save_envelope_rejections_leave_no_rows(tmp_path: Path) -> None:
    """Verify invalid/unknown inputs are rejected without inserting rows."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'reject.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    img = _make_png(tmp_path / "img.png")
    key = generate_private_key()
    valid = create_signed_record(img, key, "alice")

    with session_scope(factory) as s:
        uid = create_user(s, "alice@example.com", "pw")

    with pytest.raises(UserNotFoundError):
        with session_scope(factory) as s:
            save_envelope(s, 9999, valid)

    missing_key = copy.deepcopy(valid)
    del missing_key["signature"]
    extra_key = copy.deepcopy(valid)
    extra_key["extra"] = "nope"
    wrong_type = copy.deepcopy(valid)
    wrong_type["record_hash"] = 123
    bad_hash = copy.deepcopy(valid)
    bad_hash["record_hash"] = "0" * 64

    for bad_env in (missing_key, extra_key, wrong_type, bad_hash):
        with pytest.raises(InvalidEnvelopeError):
            with session_scope(factory) as s:
                save_envelope(s, uid, bad_env)

    child_img = _make_png(tmp_path / "child.png", color=(9, 9, 9))
    orphan_child = create_signed_record(
        child_img, key, "alice", relationship="edit", parent_envelope=valid
    )
    with pytest.raises(ParentNotFoundError):
        with session_scope(factory) as s:
            save_envelope(s, uid, orphan_child)

    with session_scope(factory) as s:
        count = s.scalar(select(func.count()).select_from(ProvenanceRecord))
        assert count == 0

    engine.dispose()


def test_duplicates_multi_user_parent_and_queries(tmp_path: Path) -> None:
    """Verify duplicate rules, child parent_record_id, and ordering queries."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'queries.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    img1 = _make_png(tmp_path / "one.png", color=(10, 10, 10))
    img2 = _make_png(tmp_path / "two.png", color=(20, 20, 20))
    key = generate_private_key()

    env_u1 = create_signed_record(img1, key, "u1")
    env_u2 = create_signed_record(img1, key, "u2")
    env_child = create_signed_record(
        img2, key, "u1", relationship="edit", parent_envelope=env_u1
    )

    with session_scope(factory) as s:
        u1 = create_user(s, "u1@example.com", "pw")
        u2 = create_user(s, "u2@example.com", "pw")
        save_envelope(s, u1, env_u1)
        save_envelope(s, u2, env_u2)
        save_envelope(s, u1, env_child)

    with pytest.raises(DuplicateRecordError):
        with session_scope(factory) as s:
            dup = create_signed_record(img1, key, "u1")
            save_envelope(s, u1, dup)

    with session_scope(factory) as s:
        child_row = s.get(ProvenanceRecord, env_child["record"]["record_id"])
        assert child_row is not None
        assert child_row.parent_record_id == env_u1["record"]["record_id"]

        file_hash = env_u1["record"]["file_sha256"]
        by_hash = find_envelopes_by_file_hash(s, file_hash.upper())
        assert [e["record"]["record_id"] for e in by_hash] == [
            env_u1["record"]["record_id"],
            env_u2["record"]["record_id"],
        ]
        assert find_envelopes_by_file_hash(s, "f" * 64) == []

        with pytest.raises(ValueError):
            find_envelopes_by_file_hash(s, "not-hex")

        u1_list = list_envelopes_for_user(s, u1)
        assert [e["record"]["record_id"] for e in u1_list] == [
            env_child["record"]["record_id"],
            env_u1["record"]["record_id"],
        ]

    engine.dispose()


def test_log_verification_and_rollback(tmp_path: Path) -> None:
    """Verify verification logging, validation, and session_scope rollback."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'logs.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    cols = {c["name"] for c in inspect(engine).get_columns("verification_logs")}
    assert cols == {
        "id",
        "submitted_sha256",
        "matched_record_id",
        "outcome",
        "created_at",
    }

    img = _make_png(tmp_path / "img.png")
    key = generate_private_key()
    env = create_signed_record(img, key, "alice")
    rec_id = env["record"]["record_id"]
    fhash = env["record"]["file_sha256"]

    with session_scope(factory) as s:
        uid = create_user(s, "alice@example.com", "pw")
        save_envelope(s, uid, env)
        log_id = log_verification(s, fhash, rec_id, OUTCOME_EXACT_MATCH)
        assert isinstance(log_id, int)

    for bad_args in (
        ("bad", None, OUTCOME_EXACT_MATCH),
        (fhash, None, "invalid_outcome"),
        (fhash, "unknown-record-id", OUTCOME_EXACT_MATCH),
    ):
        with pytest.raises(ValueError):
            with session_scope(factory) as s:
                log_verification(s, *bad_args)

    with pytest.raises(RuntimeError):
        with session_scope(factory) as s:
            create_user(s, "temp@example.com", "pw")
            raise RuntimeError("abort")

    with session_scope(factory) as s:
        assert get_user_by_email(s, "temp@example.com") is None

    engine.dispose()
