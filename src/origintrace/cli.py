"""Command-line interface for OriginTrace."""

import argparse
import getpass
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from origintrace import __version__, ops_cli
from origintrace.core.chain import verify_chain
from origintrace.core.hashing import sha256_file
from origintrace.core.metadata import UnsupportedImageError
from origintrace.core.records import RELATIONSHIPS, create_signed_record
from origintrace.core.signing import (
    SigningError,
    generate_private_key,
    key_id_for_public_key,
    load_private_key_pem,
    load_public_key_pem,
    public_key_to_pem,
    write_private_key_file,
)
from origintrace.core.verify import (
    OUTCOME_EXACT_MATCH,
    OUTCOME_NO_MATCH,
    verify_file_against_envelope,
)

_MAX_RECORD_BYTES = 1024 * 1024


def _default_private_key_path() -> Path:
    return Path(os.environ.get("SIGNING_KEY_PATH") or "keys/signing_key.pem")


def _public_key_path_for(private_key_path: Path) -> Path:
    return private_key_path.with_suffix(".pub.pem")


def _cmd_keygen(args: argparse.Namespace) -> int:
    private_path = Path(args.key) if args.key else _default_private_key_path()
    public_path = _public_key_path_for(private_path)

    if private_path.exists() or public_path.exists():
        print(
            "Error: Key file already exists. Refusing to overwrite.",
            file=sys.stderr,
        )
        return 3

    password_bytes: bytes | None = None
    if args.password:
        pw_first = getpass.getpass("Enter password for private key: ")
        pw_second = getpass.getpass("Confirm password: ")
        if not pw_first or pw_first != pw_second:
            print(
                "Error: Passwords must be non-empty and match.",
                file=sys.stderr,
            )
            return 3
        password_bytes = pw_first.encode("utf-8")

    private_key = generate_private_key()
    public_key = private_key.public_key()

    write_private_key_file(private_path, private_key, password=password_bytes)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    with public_path.open("xb") as handle:
        handle.write(public_key_to_pem(public_key))

    key_id = key_id_for_public_key(public_key)
    print(f"Private key written: {private_path}")
    print(f"Public key written: {public_path}")
    print(f"Key ID: {key_id}")
    print("Keep the private key secret. Never share it or commit it to git.")
    return 0


def _read_json_record(record_path: Path) -> dict:
    if record_path.stat().st_size > _MAX_RECORD_BYTES:
        raise ValueError("Record file exceeds maximum allowed size of 1 MiB.")

    raw_record = record_path.read_bytes()
    if len(raw_record) > _MAX_RECORD_BYTES:
        raise ValueError("Record file exceeds maximum allowed size of 1 MiB.")

    envelope = json.loads(raw_record.decode("utf-8"))
    if not isinstance(envelope, dict):
        raise ValueError("Record file must contain a JSON object.")
    return envelope


def _cmd_register(args: argparse.Namespace) -> int:
    if (args.parent is None) != (args.relationship is None):
        print(
            "Error: --parent and --relationship must be used together.",
            file=sys.stderr,
        )
        return 3

    image_path = Path(args.image)
    private_path = Path(args.key) if args.key else _default_private_key_path()
    out_path = Path(args.out) if args.out else Path(f"{image_path}.origintrace.json")

    if out_path.exists() and not args.force:
        print(
            f"Error: Output file already exists: {out_path}. "
            "Use --force to overwrite.",
            file=sys.stderr,
        )
        return 3

    parent_envelope: dict | None = None
    relationship = "original"
    now: datetime | None = None
    if args.parent is not None:
        parent_envelope = _read_json_record(Path(args.parent))
        relationship = args.relationship
        now = datetime.now(timezone.utc).replace(microsecond=0)
        parent_rec = parent_envelope.get("record")
        if isinstance(parent_rec, dict):
            parent_ts = parent_rec.get("registered_at")
            if isinstance(parent_ts, str) and parent_ts > now.strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ):
                raise ValueError("Parent record is dated in the future.")

    password_bytes: bytes | None = None
    if args.password:
        password_bytes = getpass.getpass("Enter private key password: ").encode(
            "utf-8"
        )

    private_key = load_private_key_pem(
        private_path.read_bytes(), password=password_bytes
    )
    envelope = create_signed_record(
        image_path,
        private_key,
        args.by,
        relationship=relationship,
        parent_envelope=parent_envelope,
        note=args.note,
        now=now,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(envelope, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    record = envelope["record"]
    print(f"Registered: {image_path}")
    print(f"Record ID: {record['record_id']}")
    print(f"File SHA-256: {record['file_sha256']}")
    print(f"Key ID: {envelope['public_key_id']}")
    print(f"Record saved to: {out_path}")
    print(
        "This records the file's fingerprint, who registered it and when. "
        "It does not prove the content is true."
    )
    if args.parent is not None:
        print(f"Parent record: {record['parent_record_id']}")
        print(f"Relationship: {record['relationship']}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    image_path = Path(args.image)
    record_path = Path(args.record)
    public_path = (
        Path(args.public_key)
        if args.public_key
        else _public_key_path_for(_default_private_key_path())
    )

    envelope = _read_json_record(record_path)

    public_key = load_public_key_pem(public_path.read_bytes())
    result = verify_file_against_envelope(image_path, envelope, public_key)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        if result.outcome == OUTCOME_EXACT_MATCH:
            label = "EXACT MATCH"
        elif result.outcome == OUTCOME_NO_MATCH:
            label = "NO MATCH"
        else:
            label = "INSUFFICIENT PROVENANCE"

        print(f"Result: {label}")
        print(
            f"File fingerprint matches: "
            f"{'yes' if result.file_hash_matches else 'no'}"
        )
        print(f"Signature valid: {'yes' if result.signature_valid else 'no'}")
        print(f"Record intact: {'yes' if result.record_hash_valid else 'no'}")
        print()
        for message in result.messages:
            print(message)

    if result.outcome == OUTCOME_EXACT_MATCH:
        return 0
    if result.outcome == OUTCOME_NO_MATCH:
        return 1
    return 2


def _cmd_chain(args: argparse.Namespace) -> int:
    key_paths = (
        [Path(p) for p in args.public_key]
        if args.public_key
        else [_public_key_path_for(_default_private_key_path())]
    )
    keys_by_id = {}
    for key_path in key_paths:
        pub = load_public_key_pem(key_path.read_bytes())
        keys_by_id[key_id_for_public_key(pub)] = pub

    envelopes = [_read_json_record(Path(rec)) for rec in args.records]
    chain_result = verify_chain(envelopes, lambda kid: keys_by_id.get(kid))

    image_matches: bool | None = None
    if args.image is not None:
        actual_sha256 = sha256_file(Path(args.image))
        last_link = chain_result.links[-1] if chain_result.links else None
        if chain_result.chain_valid and last_link is not None:
            image_matches = last_link.get("file_sha256") == actual_sha256
        else:
            last_env = envelopes[-1] if envelopes else {}
            last_rec = last_env.get("record") if isinstance(last_env, dict) else None
            expected = (
                last_rec.get("file_sha256") if isinstance(last_rec, dict) else None
            )
            image_matches = (
                chain_result.chain_valid
                and isinstance(expected, str)
                and expected == actual_sha256
            )

    if args.json:
        payload = chain_result.to_dict()
        payload["image_matches"] = image_matches
        print(json.dumps(payload, indent=2))
    else:
        status_label = "VALID CHAIN" if chain_result.chain_valid else "INVALID CHAIN"
        print(f"Result: {status_label}")
        print(f"Versions: {chain_result.length}")
        for link in chain_result.links:
            rel_label = (
                link["relationship"] if link["trusted"] else "Unverified record"
            )
            ts_label = link["registered_at"] if link["trusted"] else "-"
            sig_label = "ok" if link["signature_valid"] else "FAILED"
            link_label = "ok" if link["chain_link_valid"] else "FAILED"
            print(
                f"  {link['position']}. {rel_label}  {ts_label}  "
                f"signature {sig_label}  link {link_label}"
            )
        if image_matches is not None:
            print(f"Image matches newest record: {'yes' if image_matches else 'no'}")
        print()
        for message in chain_result.messages:
            print(message)

    if not chain_result.chain_valid:
        return 2
    if image_matches is False:
        return 1
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="origintrace",
        description="OriginTrace image provenance and verification CLI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=__version__,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    keygen_p = subparsers.add_parser(
        "keygen", help="Generate a new Ed25519 key pair."
    )
    keygen_p.add_argument("--key", help="Output path for the private key PEM.")
    keygen_p.add_argument(
        "--password",
        action="store_true",
        help="Encrypt the private key with a passphrase.",
    )
    keygen_p.set_defaults(func=_cmd_keygen)

    reg_p = subparsers.add_parser(
        "register", help="Create a signed provenance record for an image."
    )
    reg_p.add_argument("image", help="Path to the image file.")
    reg_p.add_argument(
        "--by", required=True, help="Identifier for who registered the image."
    )
    reg_p.add_argument("--key", help="Path to the Ed25519 private key PEM.")
    reg_p.add_argument("--out", help="Output path for the provenance record JSON.")
    reg_p.add_argument("--note", help="Optional note to include in the record.")
    reg_p.add_argument(
        "--password",
        action="store_true",
        help="Prompt for the private key passphrase.",
    )
    reg_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing output record file.",
    )
    reg_p.add_argument(
        "--parent",
        help="Path to the parent provenance record JSON.",
    )
    reg_p.add_argument(
        "--relationship",
        choices=tuple(r for r in RELATIONSHIPS if r != "original"),
        help="Relationship of this image to the parent record.",
    )
    reg_p.set_defaults(func=_cmd_register)

    ver_p = subparsers.add_parser(
        "verify", help="Verify an image against a signed provenance record."
    )
    ver_p.add_argument("image", help="Path to the image file.")
    ver_p.add_argument("record", help="Path to the provenance record JSON.")
    ver_p.add_argument("--public-key", help="Path to the Ed25519 public key PEM.")
    ver_p.add_argument(
        "--json",
        action="store_true",
        help="Output the verification result as JSON.",
    )
    ver_p.set_defaults(func=_cmd_verify)

    chain_p = subparsers.add_parser(
        "chain",
        help="Verify a version chain of provenance records (oldest first).",
    )
    chain_p.add_argument(
        "records",
        nargs="+",
        metavar="RECORD",
        help="Provenance record JSON files ordered oldest first.",
    )
    chain_p.add_argument(
        "--public-key",
        action="append",
        help="Path to an Ed25519 public key PEM (may be repeated).",
    )
    chain_p.add_argument(
        "--image",
        help="Optional image file to compare against the newest record.",
    )
    chain_p.add_argument(
        "--json",
        action="store_true",
        help="Output the chain verification result as JSON.",
    )
    chain_p.set_defaults(func=_cmd_chain)

    ops_cli.add_ops_subcommands(subparsers)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the OriginTrace CLI and return a process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (
        FileNotFoundError,
        IsADirectoryError,
        PermissionError,
        FileExistsError,
        ValueError,
        json.JSONDecodeError,
        UnsupportedImageError,
        SigningError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
