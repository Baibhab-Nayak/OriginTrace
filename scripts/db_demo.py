"""Database persistence and tamper-detection demonstration."""

import argparse
import json
import tempfile
from pathlib import Path

from sqlalchemy import text

from origintrace.core.records import create_signed_record
from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    public_key_to_pem,
)
from origintrace.core.verify import verify_file_against_envelope
from origintrace.db.models import ProvenanceRecord
from origintrace.db.repository import (
    DuplicateRecordError,
    add_signing_key,
    create_user,
    get_envelope,
    save_envelope,
)
from origintrace.db.session import (
    create_all_tables,
    create_db_engine,
    make_session_factory,
    session_scope,
)


def main() -> int:
    """Run the database layer demonstration on a single image."""
    parser = argparse.ArgumentParser(
        description="Demonstrate OriginTrace database persistence."
    )
    parser.add_argument("image_path", help="Path to an image file.")
    args = parser.parse_args()
    image_path = Path(args.image_path)

    with tempfile.TemporaryDirectory() as tmp_dir:
        db_url = f"sqlite:///{Path(tmp_dir) / 'demo.db'}"
        private_key = generate_private_key()
        public_key = private_key.public_key()
        key_id = key_id_for_public_key(public_key)
        pub_pem = public_key_to_pem(public_key).decode("utf-8")

        engine = create_db_engine(db_url)
        create_all_tables(engine)
        factory = make_session_factory(engine)

        envelope = create_signed_record(image_path, private_key, "demo-user")
        with session_scope(factory) as s:
            user_id = create_user(s, "demo@example.com", "placeholder-hash")
            add_signing_key(s, key_id, pub_pem)
            record_id = save_envelope(s, user_id, envelope)
        print(f"Saved record {record_id}")
        engine.dispose()

        engine2 = create_db_engine(db_url)
        factory2 = make_session_factory(engine2)
        with session_scope(factory2) as s:
            loaded = get_envelope(s, record_id)
            res = verify_file_against_envelope(image_path, loaded, public_key)
            print(f"Reopened database -> {res.outcome}")

            try:
                dup = create_signed_record(image_path, private_key, "demo-user")
                save_envelope(s, user_id, dup)
            except DuplicateRecordError:
                print("Duplicate registration -> rejected")

            tampered = dict(loaded["record"])
            tampered["registered_by"] = "tampered-user"
            s.execute(
                text("UPDATE records SET record_json = :rj WHERE record_id = :rid"),
                {"rj": json.dumps(tampered), "rid": record_id},
            )

        with session_scope(factory2) as s:
            tampered_env = get_envelope(s, record_id)
            res_tamp = verify_file_against_envelope(
                image_path, tampered_env, public_key
            )
            print(f"Stored row tampered -> {res_tamp.outcome}")
            row = s.get(ProvenanceRecord, record_id)
            print(f"Stored row (raw): {row.record_json if row else ''}")

        engine2.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
