"""Interactive demonstration of OriginTrace record creation and verification."""

import argparse
import copy
import json
import shutil
import tempfile
from pathlib import Path

from origintrace.core.records import create_signed_record
from origintrace.core.signing import generate_private_key
from origintrace.core.verify import verify_file_against_envelope


def main() -> int:
    """Run the OriginTrace signing and verification demo on a single image."""
    parser = argparse.ArgumentParser(
        description="Demonstrate OriginTrace signing and verification."
    )
    parser.add_argument("image_path", help="Path to an image file.")
    args = parser.parse_args()

    image_path = Path(args.image_path)
    private_key = generate_private_key()
    public_key = private_key.public_key()

    envelope = create_signed_record(image_path, private_key, "demo-user")

    res_original = verify_file_against_envelope(image_path, envelope, public_key)

    with tempfile.TemporaryDirectory() as tmp_dir:
        copied = Path(tmp_dir) / image_path.name
        shutil.copyfile(image_path, copied)
        with copied.open("ab") as handle:
            handle.write(b"\x00")
        res_modified = verify_file_against_envelope(copied, envelope, public_key)

    tampered = copy.deepcopy(envelope)
    tampered["record"]["registered_by"] = "tampered-user"
    res_tampered = verify_file_against_envelope(image_path, tampered, public_key)

    wrong_key = generate_private_key().public_key()
    res_wrong_key = verify_file_against_envelope(image_path, envelope, wrong_key)

    print(f"1. Original file      -> {res_original.outcome}")
    print(f"2. One byte changed   -> {res_modified.outcome}")
    print(f"3. Record tampered    -> {res_tampered.outcome}")
    print(f"4. Wrong public key   -> {res_wrong_key.outcome}")
    print()
    print("Signed record:")
    print(json.dumps(envelope, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
