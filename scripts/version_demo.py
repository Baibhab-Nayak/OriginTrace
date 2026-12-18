"""Version history, branching, and tamper-detection demonstration."""

import argparse
import json
import shutil
import sqlite3
import tempfile
from pathlib import Path

from PIL import Image

from origintrace import service
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate, repository
from origintrace.db.session import (
    create_db_engine,
    make_session_factory,
    session_scope,
)
from origintrace.keymanager import load_signer
from origintrace.versions import (
    VersionError,
    get_chain,
    register_version,
    verify_file_with_history,
    verify_record_chain,
)


def main() -> int:
    """Run the version-history demonstration on a single image."""
    parser = argparse.ArgumentParser(
        description="Demonstrate OriginTrace version history and branching."
    )
    parser.add_argument("image_path", help="Path to an image file.")
    args = parser.parse_args()
    image_path = Path(args.image_path)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        db_file = tmp_root / "version_demo.db"
        db_url = f"sqlite:///{db_file.as_posix()}"
        key_path = tmp_root / "signing_key.pem"
        write_private_key_file(key_path, generate_private_key())
        migrate.upgrade_to_head(db_url)

        v2_path = tmp_root / "v2_resized.png"
        v3_path = tmp_root / "v3_cropped.png"
        branch_path = tmp_root / "branch_rotated.png"
        extra_path = tmp_root / "extra_rotated.png"
        with Image.open(image_path) as img:
            w, h = img.size
            v2_img = img.resize((max(1, int(w * 0.8)), max(1, int(h * 0.8))))
            v2_img.save(v2_path, format="PNG")
            bw, bh = v2_img.size
            inset_x = max(0, int(bw * 0.1))
            inset_y = max(0, int(bh * 0.1))
            box = (
                inset_x,
                inset_y,
                max(inset_x + 1, bw - inset_x),
                max(inset_y + 1, bh - inset_y),
            )
            v2_img.crop(box).save(v3_path, format="PNG")
            img.rotate(90, expand=True).save(branch_path, format="PNG")
            img.rotate(180, expand=True).save(extra_path, format="PNG")

        engine = create_db_engine(db_url)
        factory = make_session_factory(engine)
        with session_scope(factory) as s:
            demo_id = repository.create_user(s, "demo@example.com", "pw1")
            other_id = repository.create_user(s, "other@example.com", "pw2")
            signer = load_signer(s, key_path)

            r1 = service.register_file(s, signer, demo_id, image_path, "demo")
            r2 = register_version(
                s,
                signer,
                demo_id,
                r1["record_id"],
                v2_path,
                "demo",
                relationship="edit",
            )
            r3 = register_version(
                s,
                signer,
                demo_id,
                r2["record_id"],
                v3_path,
                "demo",
                relationship="crop",
            )
            print(f"Registered V1 (original) {r1['record_id'][:8]}")
            print(f"Registered V2 (edit) {r2['record_id'][:8]}")
            print(f"Registered V3 (crop) {r3['record_id'][:8]}")

            chain_v3 = get_chain(s, r3["record_id"])
            res_v3 = verify_record_chain(s, r3["record_id"])
            order = " > ".join(e["record"]["relationship"] for e in chain_v3)
            print(f"Chain length -> {res_v3.length}")
            print(f"Chain order -> {order}")
            print(f"Chain intact -> {res_v3.chain_valid}")

            r_br = register_version(
                s,
                signer,
                demo_id,
                r1["record_id"],
                branch_path,
                "demo",
                relationship="edit",
            )
            res_br = verify_record_chain(s, r_br["record_id"])
            print(
                f"Branch from V1 (rotate) -> chain length {res_br.length}, "
                f"intact {res_br.chain_valid}"
            )

        try:
            with session_scope(factory) as s:
                register_version(
                    s,
                    signer,
                    other_id,
                    r3["record_id"],
                    extra_path,
                    "other",
                    relationship="edit",
                )
        except repository.ParentNotFoundError:
            print("Other user extending this chain -> rejected")

        v3_copy = tmp_root / "v3_copy.png"
        shutil.copyfile(v3_path, v3_copy)
        try:
            with session_scope(factory) as s:
                register_version(
                    s,
                    signer,
                    demo_id,
                    r3["record_id"],
                    v3_copy,
                    "demo",
                    relationship="other",
                )
        except repository.DuplicateRecordError:
            print("Identical copy as a new version -> rejected")

        engine.dispose()

        engine2 = create_db_engine(db_url)
        factory2 = make_session_factory(engine2)
        with session_scope(factory2) as s:
            res_reopen = verify_record_chain(s, r3["record_id"])
            print(f"Reopened database, V3 history -> intact {res_reopen.chain_valid}")
        engine2.dispose()

        with sqlite3.connect(db_file) as conn:
            tamp = dict(r1["envelope"]["record"])
            tamp["registered_by"] = "tampered-user"
            conn.execute(
                "UPDATE records SET record_json = ? WHERE record_id = ?",
                (json.dumps(tamp), r1["record_id"]),
            )
            conn.commit()

        engine3 = create_db_engine(db_url)
        factory3 = make_session_factory(engine3)
        with session_scope(factory3) as s:
            res_tamp = verify_record_chain(s, r3["record_id"])
            print(f"Stored V1 tampered -> chain intact {res_tamp.chain_valid}")

            hist_v3 = verify_file_with_history(s, v3_path)
            cv = hist_v3["matches"][0]["result"]["chain_valid"]
            print(
                f"V3 file after tampering -> {hist_v3['outcome']}, "
                f"chain_valid {cv}"
            )

        try:
            with session_scope(factory3) as s:
                register_version(
                    s,
                    signer,
                    demo_id,
                    r3["record_id"],
                    extra_path,
                    "demo",
                    relationship="edit",
                )
        except VersionError:
            print("Extending a tampered chain -> rejected")

        engine3.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
