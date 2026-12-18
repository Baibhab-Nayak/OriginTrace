"""Tests for key lifecycle management, rotation, and verification lookup."""

import copy
import os
from pathlib import Path

import pytest
from PIL import Image
from sqlalchemy import func, select, text

from origintrace.core.hashing import sha256_file
from origintrace.core.records import create_signed_record
from origintrace.core.signing import (
    SigningError,
    generate_private_key,
    key_id_for_public_key,
    public_key_to_pem,
    write_private_key_file,
)
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_INSUFFICIENT,
    OUTCOME_NO_MATCH,
)
from origintrace.db import repository
from origintrace.db.models import SigningKey
from origintrace.db.session import (
    create_all_tables,
    create_db_engine,
    make_session_factory,
    session_scope,
)
from origintrace.keymanager import (
    KeyFilePermissionError,
    KeyIntegrityError,
    KeyManagerError,
    KeyRetiredError,
    UnknownKeyError,
    get_key_path,
    get_verification_key,
    load_signer,
    rotate_signing_key,
    verify_stored_envelope,
)


def _make_png(path: Path, color: tuple[int, int, int] = (5, 10, 15)) -> Path:
    Image.new("RGB", (20, 20), color=color).save(path, format="PNG")
    return path


def test_load_signer_registers_key_idempotently_and_hides_secret(
    tmp_path: Path,
) -> None:
    """Verify load_signer registers active key, is idempotent, and safe repr."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'km.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    key_path = tmp_path / "keys" / "server.pem"
    priv = generate_private_key()
    write_private_key_file(key_path, priv)
    expected_kid = key_id_for_public_key(priv.public_key())

    with session_scope(factory) as s:
        signer1 = load_signer(s, key_path)
        signer2 = load_signer(s, key_path)
        assert signer1.key_id == expected_kid
        assert signer2.key_id == expected_kid

        row = repository.get_signing_key(s, expected_kid)
        assert row is not None
        assert row["status"] == "active"
        assert "PRIVATE" not in row["public_key_pem"]

        count = s.scalar(select(func.count()).select_from(SigningKey))
        assert count == 1

    rep = repr(signer1)
    assert expected_kid in rep
    assert "BEGIN" not in rep
    assert "PRIVATE" not in rep
    engine.dispose()


def test_encrypted_key_password_and_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify password arg, SIGNING_KEY_PATH, and SIGNING_KEY_PASSWORD."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'env.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    key_path = tmp_path / "enc.pem"
    priv = generate_private_key()
    write_private_key_file(key_path, priv, password=b"hunter2")

    monkeypatch.setenv("SIGNING_KEY_PATH", str(key_path))
    monkeypatch.setenv("SIGNING_KEY_PASSWORD", "hunter2")
    assert get_key_path() == str(key_path)

    with session_scope(factory) as s:
        signer_env = load_signer(s)
        assert signer_env.key_id == key_id_for_public_key(priv.public_key())

    with session_scope(factory) as s:
        signer_arg = load_signer(s, key_path, password=b"hunter2")
        assert signer_arg.key_id == signer_env.key_id

    with pytest.raises(SigningError):
        with session_scope(factory) as s:
            load_signer(s, key_path, password=b"wrong")

    with pytest.raises(FileNotFoundError):
        with session_scope(factory) as s:
            load_signer(s, tmp_path / "missing.pem")

    engine.dispose()


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions not enforced on Windows")
def test_posix_key_file_permissions(tmp_path: Path) -> None:
    """Verify permissive key mode 0o644 raises KeyFilePermissionError on POSIX."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'perm.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    key_path = tmp_path / "posix.pem"
    write_private_key_file(key_path, generate_private_key())
    os.chmod(key_path, 0o644)

    with pytest.raises(KeyFilePermissionError):
        with session_scope(factory) as s:
            load_signer(s, key_path)

    os.chmod(key_path, 0o600)
    with session_scope(factory) as s:
        load_signer(s, key_path)

    engine.dispose()


def test_load_signer_rejects_retired_and_tampered_active_key(
    tmp_path: Path,
) -> None:
    """Verify retired keys and mismatched stored PEMs raise errors."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'integrity.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    key_path = tmp_path / "k.pem"
    priv = generate_private_key()
    write_private_key_file(key_path, priv)
    kid = key_id_for_public_key(priv.public_key())
    other_pem = public_key_to_pem(generate_private_key().public_key()).decode(
        "utf-8"
    )

    with session_scope(factory) as s:
        load_signer(s, key_path)
        s.execute(
            text(
                "UPDATE signing_keys SET public_key_pem = :pem WHERE key_id = :kid"
            ),
            {"pem": other_pem, "kid": kid},
        )

    with pytest.raises(KeyIntegrityError):
        with session_scope(factory) as s:
            load_signer(s, key_path)

    with pytest.raises(KeyIntegrityError):
        with session_scope(factory) as s:
            get_verification_key(s, kid)

    with session_scope(factory) as s:
        s.execute(
            text(
                "UPDATE signing_keys SET public_key_pem = :pem, status = 'retired' "
                "WHERE key_id = :kid"
            ),
            {
                "pem": public_key_to_pem(priv.public_key()).decode("utf-8"),
                "kid": kid,
            },
        )

    with pytest.raises(KeyRetiredError):
        with session_scope(factory) as s:
            load_signer(s, key_path)

    with session_scope(factory) as s:
        _, status = get_verification_key(s, kid)
        assert status == "retired"

    with pytest.raises(UnknownKeyError):
        with session_scope(factory) as s:
            get_verification_key(s, "0000000000000000")

    engine.dispose()


def test_verify_stored_envelope_and_rotation(tmp_path: Path) -> None:
    """Verify stored envelope verification and full key rotation lifecycle."""
    engine = create_db_engine(f"sqlite:///{tmp_path / 'rotate.db'}")
    create_all_tables(engine)
    factory = make_session_factory(engine)

    key1_path = tmp_path / "key1.pem"
    key2_path = tmp_path / "key2.pem"
    write_private_key_file(key1_path, generate_private_key())
    key1_bytes_before = key1_path.read_bytes()

    img1 = _make_png(tmp_path / "img1.png", color=(1, 2, 3))
    img2 = _make_png(tmp_path / "img2.png", color=(4, 5, 6))

    with session_scope(factory) as s:
        signer1 = load_signer(s, key1_path)
        env1 = create_signed_record(img1, signer1.private_key, "alice")
        res, status = verify_stored_envelope(s, env1, sha256_file(img1))
        assert res.outcome == OUTCOME_EXACT_MATCH
        assert status == "active"

        res_changed, _ = verify_stored_envelope(s, env1, sha256_file(img2))
        assert res_changed.outcome == OUTCOME_NO_MATCH

        tampered = copy.deepcopy(env1)
        tampered["record"]["registered_by"] = "mallory"
        res_tamp, _ = verify_stored_envelope(s, tampered, sha256_file(img1))
        assert res_tamp.outcome == OUTCOME_INSUFFICIENT

        unknown_env = copy.deepcopy(env1)
        unknown_env["public_key_id"] = "ffffffffffffffff"
        res_unk, status_unk = verify_stored_envelope(
            s, unknown_env, sha256_file(img1)
        )
        assert res_unk.outcome == OUTCOME_INSUFFICIENT
        assert status_unk is None

        for bad in (None, [], "bad"):
            res_bad, status_bad = verify_stored_envelope(
                s, bad, sha256_file(img1)
            )
            assert res_bad.outcome == OUTCOME_INSUFFICIENT
            assert status_bad is None

        kid2 = rotate_signing_key(s, signer1.key_id, key2_path)

    assert key1_path.read_bytes() == key1_bytes_before
    assert key2_path.exists()

    with session_scope(factory) as s:
        old_row = repository.get_signing_key(s, signer1.key_id)
        new_row = repository.get_signing_key(s, kid2)
        assert old_row is not None and old_row["status"] == "retired"
        assert new_row is not None and new_row["status"] == "active"

        signer2 = load_signer(s, key2_path)
        assert signer2.key_id == kid2

        res_old, st_old = verify_stored_envelope(s, env1, sha256_file(img1))
        assert res_old.outcome == OUTCOME_EXACT_MATCH
        assert st_old == "retired"
        assert any("retired key" in m.lower() for m in res_old.messages)

        bad_sig_old = copy.deepcopy(env1)
        sig = bad_sig_old["signature"]
        bad_sig_old["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        res_bad_old, _ = verify_stored_envelope(
            s, bad_sig_old, sha256_file(img1)
        )
        assert res_bad_old.outcome == OUTCOME_INSUFFICIENT

        env2 = create_signed_record(img2, signer2.private_key, "alice")
        res_new, st_new = verify_stored_envelope(s, env2, sha256_file(img2))
        assert res_new.outcome == OUTCOME_EXACT_MATCH
        assert st_new == "active"
        assert not any("retired key" in m.lower() for m in res_new.messages)

    # Rotation failure rolls back DB cleanly
    with pytest.raises(FileExistsError):
        with session_scope(factory) as s:
            rotate_signing_key(s, kid2, key1_path)

    with session_scope(factory) as s:
        assert repository.get_signing_key(s, kid2)["status"] == "active"
        count = s.scalar(select(func.count()).select_from(SigningKey))
        assert count == 2

    with pytest.raises(UnknownKeyError):
        with session_scope(factory) as s:
            rotate_signing_key(s, "0000000000000000", tmp_path / "k3.pem")

    with pytest.raises(KeyManagerError):
        with session_scope(factory) as s:
            rotate_signing_key(s, signer1.key_id, tmp_path / "k3.pem")

    engine.dispose()
