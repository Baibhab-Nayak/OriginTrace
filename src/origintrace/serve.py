"""Production server entrypoint (`python -m origintrace.serve`)."""

import argparse
import os
import sys
from collections.abc import Mapping
from pathlib import Path

import uvicorn

from origintrace import keymanager
from origintrace.core.signing import (
    SigningError,
    generate_private_key,
    public_key_to_pem,
    write_private_key_file,
)
from origintrace.db import migrate
from origintrace.db.session import (
    create_db_engine,
    get_database_url,
    make_session_factory,
    session_scope,
)
from origintrace.keymanager import (
    KeyFilePermissionError,
    KeyIntegrityError,
    KeyRetiredError,
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class ServeError(Exception):
    """Raised when server startup preflight checks fail."""


def prepare(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Run migrations and verify or generate the server's signing key."""
    env_map = env if env is not None else os.environ
    db_url = get_database_url()
    migrate.upgrade_to_head(db_url)

    key_path = Path(keymanager.get_key_path())
    auto_keygen = (
        env_map.get("ORIGINTRACE_AUTO_KEYGEN", "").strip().lower() == "true"
    )

    if not key_path.exists():
        if not auto_keygen:
            raise ServeError(
                "No signing key found. Create one with: "
                f"python -m origintrace keygen --key {key_path}"
            )
        priv_key = generate_private_key()
        write_private_key_file(key_path, priv_key)
        pub_path = key_path.with_suffix(".pub.pem")
        if not pub_path.exists():
            pub_path.parent.mkdir(parents=True, exist_ok=True)
            with pub_path.open("xb") as handle:
                handle.write(public_key_to_pem(priv_key.public_key()))

    engine = create_db_engine(db_url)
    factory = make_session_factory(engine)
    try:
        with session_scope(factory) as session:
            signer = keymanager.load_signer(session)
            key_id = signer.key_id
    except (
        FileNotFoundError,
        KeyRetiredError,
        KeyIntegrityError,
        KeyFilePermissionError,
        SigningError,
    ) as exc:
        raise ServeError(f"Signing key check failed: {exc}") from exc
    finally:
        engine.dispose()

    return {"key_id": key_id, "database": "ready"}


def main(argv: list[str] | None = None) -> int:
    """Run startup checks and launch the production ASGI server."""
    parser = argparse.ArgumentParser(
        description="Serve OriginTrace API and frontend for production."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host.")
    parser.add_argument("--port", type=int, default=8000, help="Bind port.")
    parser.add_argument(
        "--frontend-dir",
        default=os.environ.get("ORIGINTRACE_FRONTEND_DIR"),
        help="Path to the built frontend dist directory.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run migrations and key checks, then exit 0.",
    )
    args = parser.parse_args(argv)

    allow_remote = (
        os.environ.get("ORIGINTRACE_ALLOW_REMOTE", "").strip().lower()
        == "true"
    )
    if args.host not in _LOOPBACK_HOSTS and not allow_remote:
        print(
            "Error: Refusing non-loopback host without "
            "ORIGINTRACE_ALLOW_REMOTE=true.",
            file=sys.stderr,
        )
        return 3

    if args.frontend_dir is not None:
        os.environ["ORIGINTRACE_FRONTEND_DIR"] = args.frontend_dir

    try:
        info = prepare(os.environ)
    except ServeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3

    if args.check:
        print(f"Key ID: {info['key_id']}")
        print("Ready")
        return 0

    uvicorn.run(
        "origintrace.api.serve:create_production_app",
        factory=True,
        host=args.host,
        port=args.port,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
