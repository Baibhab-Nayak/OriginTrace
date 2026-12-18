"""Key rotation and key-integrity demonstration."""

import argparse
import shutil
import tempfile
from pathlib import Path

from sqlalchemy import text

from origintrace.core.hashing import sha256_file
from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import repository
from origintrace.db.session import (
    create_all_tables,
    create_db_engine,
    make_session_factory,
    session_scope,
)
from origintrace.keymanager import (
    KeyIntegrityError,
    KeyRetiredError,
    get_verification_key,
    load_signer,
    rotate_signing_key,
    verify_stored_envelope,
)


def main() -> int:
    """Run the key management and rotation demo on a single image."""
    parser = argparse.ArgumentParser(
        description="Demonstrate OriginTrace key management and rotation."
    )
    parser.add_argument("image_path", help="Path to an image file.")
    args = parser.parse_args()
    image_path = Path(args.image_path)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        key1_path = tmp_root / "key1.pem"
        key2_path = tmp_root / "key2.pem"
        write_private_key_file(key1_path, generate_private_key())

        engine = create_db_engine(f"sqlite:///{tmp_root / 'demo.db'}")
        create_all_tables(engine)
        factory = make_session_factory(engine)

        with session_scope(factory) as s:
            user_id = repository.create_user(
                s, "demo@example.com", "placeholder-hash"
            )
            signer1 = load_signer(s, key1_path)
            kid1 = signer1.key_id
            env1 = create_signed_record(
                image_path, signer1.private_key, "demo-user"
            )
            repository.save_envelope(s, user_id, env1)
            res1, st1 = verify_stored_envelope(
                s, env1, sha256_file(image_path)
            )
            print(f"Signed with key {kid1} -> {res1.outcome} (key {st1})")

            kid2 = rotate_signing_key(s, kid1, key2_path)
            old_row = repository.get_signing_key(s, kid1)
            print(
                f"Key {kid1} after rotation -> "
                f"{old_row['status'] if old_row else 'missing'}"
            )

            res_old, st_old = verify_stored_envelope(
                s, env1, sha256_file(image_path)
            )
            print(f"Old record after rotation -> {res_old.outcome} (key {st_old})")

            copied = tmp_root / f"copy_{image_path.name}"
            shutil.copyfile(image_path, copied)
            with copied.open("ab") as handle:
                handle.write(b"\x00")

            signer2 = load_signer(s, key2_path)
            env2 = create_signed_record(copied, signer2.private_key, "demo-user")
            repository.save_envelope(s, user_id, env2)
            res2, st2 = verify_stored_envelope(s, env2, sha256_file(copied))
            print(f"New record signed with key {kid2} -> {res2.outcome} (key {st2})")

            try:
                load_signer(s, key1_path)
            except KeyRetiredError:
                print("Signing with retired key -> rejected")

            key1_row = repository.get_signing_key(s, kid1)
            s.execute(
                text(
                    "UPDATE signing_keys SET public_key_pem = :pem "
                    "WHERE key_id = :kid"
                ),
                {
                    "pem": key1_row["public_key_pem"] if key1_row else "",
                    "kid": kid2,
                },
            )
            try:
                get_verification_key(s, kid2)
            except KeyIntegrityError:
                print("Swapped public key in database -> rejected")

        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
