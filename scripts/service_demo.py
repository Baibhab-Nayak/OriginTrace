"""End-to-end service layer demonstration with Alembic migrations."""

import argparse
import shutil
import tempfile
from pathlib import Path

from PIL import Image
from sqlalchemy import text

from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)
from origintrace.keymanager import load_signer
from origintrace.service import register_file, verify_file


def main() -> int:
    """Run the end-to-end service demonstration on a single image."""
    parser = argparse.ArgumentParser(
        description="Demonstrate OriginTrace registration and verification service."
    )
    parser.add_argument("image_path", help="Path to an image file.")
    args = parser.parse_args()
    image_path = Path(args.image_path)

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        db_url = f"sqlite:///{(tmp_root / 'service_demo.db').as_posix()}"
        key_path = tmp_root / "signing_key.pem"
        write_private_key_file(key_path, generate_private_key())

        migrate.upgrade_to_head(db_url)
        print(f"Database schema version -> {migrate.current_revision(db_url)}")

        engine1 = create_db_engine(db_url)
        factory1 = make_session_factory(engine1)
        with session_scope(factory1) as s:
            user_id = repository.create_user(
                s, "demo@example.com", "placeholder-hash"
            )
            signer = load_signer(s, key_path)
            reg = register_file(s, signer, user_id, image_path, "demo-user")
            record_id = reg["record_id"]
            print(f"Registered record {record_id} (key {reg['key_id']})")
        engine1.dispose()

        engine2 = create_db_engine(db_url)
        factory2 = make_session_factory(engine2)
        with session_scope(factory2) as s:
            res_orig = verify_file(s, image_path)
            print(f"Reopened database -> {res_orig['outcome']}")

            copied = tmp_root / f"changed_{image_path.name}"
            shutil.copyfile(image_path, copied)
            with copied.open("ab") as handle:
                handle.write(b"\x00")
            res_changed = verify_file(s, copied)
            print(f"Changed file (one byte) -> {res_changed['outcome']}")

            other_img = tmp_root / "unregistered.png"
            Image.new("RGB", (16, 16), color=(12, 34, 56)).save(
                other_img, format="PNG"
            )
            res_other = verify_file(s, other_img)
            print(f"Different image, never registered -> {res_other['outcome']}")

            try:
                signer2 = load_signer(s, key_path)
                register_file(s, signer2, user_id, image_path, "demo-user")
            except repository.DuplicateRecordError:
                print("Duplicate registration -> rejected")

            env = repository.get_envelope(s, record_id)
            tampered_record = dict(env["record"]) if env else {}
            tampered_record["registered_by"] = "tampered-user"
            import json

            s.execute(
                text(
                    "UPDATE records SET record_json = :rj "
                    "WHERE record_id = :rid"
                ),
                {"rj": json.dumps(tampered_record), "rid": record_id},
            )

        with session_scope(factory2) as s:
            res_tampered = verify_file(s, image_path)
            print(f"Stored record tampered -> {res_tampered['outcome']}")

        engine2.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
