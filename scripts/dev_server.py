"""One-command local development server for OriginTrace."""

import argparse
import os
import sys
from collections.abc import MutableMapping
from pathlib import Path

import uvicorn

from origintrace.core.signing import (
    generate_private_key,
    key_id_for_public_key,
    load_private_key_pem,
    public_key_to_pem,
    write_private_key_file,
)
from origintrace.db import migrate

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def prepare(data_dir: Path, env: MutableMapping[str, str]) -> dict[str, str]:
    """Ensure dev data directory, Ed25519 key pair, env defaults, and DB exist."""
    data_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = data_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)

    priv_path = keys_dir / "signing_key.pem"
    pub_path = keys_dir / "signing_key.pub.pem"

    if not priv_path.exists():
        priv_key = generate_private_key()
        write_private_key_file(priv_path, priv_key)
    else:
        priv_key = load_private_key_pem(priv_path.read_bytes())

    pub_key = priv_key.public_key()
    if not pub_path.exists():
        with pub_path.open("xb") as handle:
            handle.write(public_key_to_pem(pub_key))

    db_file = data_dir / "origintrace.db"
    default_db_url = f"sqlite:///{db_file.resolve().as_posix()}"

    env.setdefault("DATABASE_URL", default_db_url)
    env.setdefault("SIGNING_KEY_PATH", str(priv_path))
    env.setdefault("ORIGINTRACE_ENV", "development")

    migrate.upgrade_to_head(env["DATABASE_URL"])

    return {
        "database": str(db_file),
        "key_id": key_id_for_public_key(pub_key),
        "key_path": str(priv_path),
    }


def main(argv: list[str] | None = None) -> int:
    """Prepare the local dev environment and optionally run Uvicorn."""
    parser = argparse.ArgumentParser(
        description="Run the OriginTrace local development API server."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host.")
    parser.add_argument("--port", type=int, default=8000, help="Bind port.")
    parser.add_argument(
        "--data-dir",
        default=".devdata",
        help="Directory for local SQLite DB and development keys.",
    )
    parser.add_argument(
        "--reload", action="store_true", help="Enable Uvicorn auto-reload."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Prepare DB and keys and exit 0 without starting the server.",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Allow binding to non-loopback addresses.",
    )
    args = parser.parse_args(argv)

    if args.host not in _LOOPBACK_HOSTS and not args.allow_remote:
        print(
            "Error: Refusing non-loopback host without --allow-remote.",
            file=sys.stderr,
        )
        return 3

    info = prepare(Path(args.data_dir), os.environ)
    print(f"Data dir: {args.data_dir}")
    print(f"Key ID: {info['key_id']}")
    print(f"API: http://{args.host}:{args.port}")
    print(f"Docs: http://{args.host}:{args.port}/docs")

    if args.check:
        return 0

    uvicorn.run(
        "origintrace.api.main:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=args.reload,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
