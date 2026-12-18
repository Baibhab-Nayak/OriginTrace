"""Operational CLI subcommands: audit, backup, and restore-check."""

import argparse
import getpass
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from alembic.script import ScriptDirectory
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError

import origintrace
from origintrace import audit, keymanager
from origintrace.api.settings import get_settings
from origintrace.core.hashing import sha256_file
from origintrace.core.signing import (
    SigningError,
    key_id_for_public_key,
    load_private_key_pem,
)
from origintrace.db import auth_repository, migrate, queries
from origintrace.db.models import AuthToken, SigningKey, VerificationLog
from origintrace.db.session import (
    create_db_engine,
    get_database_url,
    make_session_factory,
    session_scope,
)

_MAX_MANIFEST_BYTES = 1024 * 1024
_MANIFEST_KEYS = frozenset(
    {
        "created_at",
        "tool_version",
        "database_file",
        "sha256",
        "size_bytes",
        "schema_revision",
        "record_count",
        "user_count",
        "includes_key",
    }
)


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cmd_audit(args: argparse.Namespace) -> int:
    url = get_database_url()
    engine = create_db_engine(url)
    factory = make_session_factory(engine)
    try:
        with session_scope(factory) as session:
            report = audit.audit_database(session, max_records=args.limit)
    except SQLAlchemyError:
        print("Error: Could not audit the database.", file=sys.stderr)
        return 3
    finally:
        engine.dispose()

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Records checked: {report.records_checked}")
        print(f"Keys checked: {report.keys_checked}")
        print(f"Chains checked: {report.chains_checked}")
        print(f"Findings: {len(report.findings)}")
        for finding in report.findings:
            rid = finding.record_id if finding.record_id is not None else "-"
            print(f"{finding.code} {rid} {finding.detail}")

    return 0 if report.ok else 2


def _cmd_backup(args: argparse.Namespace) -> int:
    raw_url = get_database_url()
    parsed = make_url(raw_url)
    if (
        not parsed.drivername.startswith("sqlite")
        or not parsed.database
        or parsed.database == ":memory:"
    ):
        print(
            "Error: Backups are only supported for SQLite databases.",
            file=sys.stderr,
        )
        return 3

    src_path = Path(parsed.database).resolve()
    if not src_path.is_file():
        print("Error: Source SQLite database file does not exist.", file=sys.stderr)
        return 3

    out_dir = Path(args.out)
    if out_dir.exists():
        print(
            f"Error: Backup destination already exists: {out_dir}",
            file=sys.stderr,
        )
        return 3

    key_src: Path | None = None
    if args.include_key:
        key_src = Path(keymanager.get_key_path())
        if not key_src.is_file():
            print("Error: Signing key file does not exist.", file=sys.stderr)
            return 3

    out_dir.mkdir(parents=True, mode=0o700)
    if os.name != "nt":
        os.chmod(out_dir, 0o700)

    dst_db = out_dir / "origintrace.db"
    src_uri = f"{src_path.as_uri()}?mode=ro"
    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    try:
        src_conn = sqlite3.connect(src_uri, uri=True, timeout=5.0)
        dst_conn = sqlite3.connect(str(dst_db))
        src_conn.backup(dst_conn)

        row = dst_conn.execute("PRAGMA integrity_check").fetchone()
        if not row or row[0] != "ok":
            dst_conn.close()
            dst_conn = None
            dst_db.unlink(missing_ok=True)
            print("Error: Backup database failed integrity_check.", file=sys.stderr)
            return 3

        rev_table = dst_conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='alembic_version'"
        ).fetchone()
        schema_rev: str | None = None
        if rev_table is not None:
            rev_row = dst_conn.execute(
                "SELECT version_num FROM alembic_version LIMIT 1"
            ).fetchone()
            schema_rev = rev_row[0] if rev_row else None

        rec_count = int(dst_conn.execute("SELECT COUNT(*) FROM records").fetchone()[0])
        usr_count = int(dst_conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()

    if key_src is not None:
        key_dir = out_dir / "key"
        key_dir.mkdir(mode=0o700)
        if os.name != "nt":
            os.chmod(key_dir, 0o700)
        key_dst = key_dir / key_src.name
        fd = os.open(
            str(key_dst),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(key_src.read_bytes())
        except Exception:
            key_dst.unlink(missing_ok=True)
            raise
        print(
            "WARNING: this backup contains your private signing key. "
            "Store it somewhere safe and never commit it."
        )

    db_sha = sha256_file(dst_db)
    db_size = dst_db.stat().st_size
    manifest = {
        "created_at": _utc_now_str(),
        "tool_version": origintrace.__version__,
        "database_file": "origintrace.db",
        "sha256": db_sha,
        "size_bytes": db_size,
        "schema_revision": schema_rev,
        "record_count": rec_count,
        "user_count": usr_count,
        "includes_key": bool(args.include_key),
    }
    (out_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    print(f"Backup created: {out_dir}")
    print(f"Database SHA-256: {db_sha}")
    print(f"Records: {rec_count}")
    return 0


def _cmd_restore_check(args: argparse.Namespace) -> int:
    backup_dir = Path(args.backup_dir)
    if not backup_dir.is_dir():
        print("Error: Backup directory does not exist.", file=sys.stderr)
        return 3

    manifest_path = backup_dir / "MANIFEST.json"
    if not manifest_path.is_file():
        print("Error: MANIFEST.json is missing.", file=sys.stderr)
        return 3

    if manifest_path.stat().st_size > _MAX_MANIFEST_BYTES:
        print("Error: MANIFEST.json exceeds 1 MiB limit.", file=sys.stderr)
        return 3

    raw_manifest = manifest_path.read_bytes()
    if len(raw_manifest) > _MAX_MANIFEST_BYTES:
        print("Error: MANIFEST.json exceeds 1 MiB limit.", file=sys.stderr)
        return 3

    manifest = json.loads(raw_manifest.decode("utf-8"))
    if not isinstance(manifest, dict) or not _MANIFEST_KEYS.issubset(manifest.keys()):
        print("Error: MANIFEST.json is missing required fields.", file=sys.stderr)
        return 3

    db_rel = manifest.get("database_file")
    if (
        not isinstance(db_rel, str)
        or not db_rel
        or "/" in db_rel
        or "\\" in db_rel
        or ".." in db_rel
    ):
        print("Error: Invalid database_file path in MANIFEST.json.", file=sys.stderr)
        return 3

    db_path = (backup_dir / db_rel).resolve()
    if not db_path.is_relative_to(backup_dir.resolve()) or not db_path.is_file():
        print("Error: Backup database file not found.", file=sys.stderr)
        return 3

    actual_size = db_path.stat().st_size
    actual_sha = sha256_file(db_path)
    files_ok = actual_size == manifest.get("size_bytes") and actual_sha == manifest.get(
        "sha256"
    )

    integrity_ok = False
    audit_findings = 0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        copy_path = Path(tmp_dir) / db_rel
        shutil.copy2(db_path, copy_path)
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(str(copy_path))
            row = conn.execute("PRAGMA integrity_check").fetchone()
            integrity_ok = bool(row and row[0] == "ok")
        except sqlite3.DatabaseError:
            integrity_ok = False
        finally:
            if conn is not None:
                conn.close()

        if integrity_ok:
            engine = create_db_engine(f"sqlite:///{copy_path.as_posix()}")
            factory = make_session_factory(engine)
            try:
                with session_scope(factory) as session:
                    report = audit.audit_database(session)
                    audit_findings = len(report.findings)
            except SQLAlchemyError:
                integrity_ok = False
            finally:
                engine.dispose()

    passed = files_ok and integrity_ok and audit_findings == 0
    print(f"Backup files: {'ok' if files_ok else 'PROBLEM'}")
    print(f"Integrity check: {'ok' if integrity_ok else 'PROBLEM'}")
    print(f"Audit findings: {audit_findings}")
    print(f"Restore check: {'PASSED' if passed else 'FAILED'}")
    return 0 if passed else 2


def _doctor_checks() -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []

    if sys.version_info >= (3, 11):
        checks.append(
            {
                "name": "python_version",
                "status": "PASS",
                "message": (
                    f"Python {sys.version_info.major}.{sys.version_info.minor} "
                    "is supported."
                ),
            }
        )
    else:
        checks.append(
            {
                "name": "python_version",
                "status": "FAIL",
                "message": "Python 3.11 or newer is required.",
            }
        )

    db_ok = False
    raw_url = get_database_url()
    parsed = make_url(raw_url)
    sqlite_missing = (
        parsed.drivername.startswith("sqlite")
        and parsed.database
        and parsed.database != ":memory:"
        and not Path(parsed.database).is_file()
    )
    engine = None
    if sqlite_missing:
        checks.append(
            {
                "name": "database",
                "status": "FAIL",
                "message": "Database file does not exist.",
            }
        )
    else:
        try:
            engine = create_db_engine(raw_url)
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            head_rev = ScriptDirectory.from_config(
                migrate.get_alembic_config()
            ).get_current_head()
            current_rev = migrate.current_revision(raw_url)
            if current_rev == head_rev and head_rev is not None:
                db_ok = True
                checks.append(
                    {
                        "name": "database",
                        "status": "PASS",
                        "message": f"Database reachable at revision {current_rev}.",
                    }
                )
            else:
                checks.append(
                    {
                        "name": "database",
                        "status": "FAIL",
                        "message": "Database is not at the head migration revision.",
                    }
                )
        except Exception:
            checks.append(
                {
                    "name": "database",
                    "status": "FAIL",
                    "message": "Database is unreachable or unreadable.",
                }
            )

    key_path = Path(keymanager.get_key_path())
    try:
        if not key_path.is_file():
            raise FileNotFoundError("Signing key file is missing.")
        keymanager.check_key_file_permissions(key_path)
        priv = load_private_key_pem(
            key_path.read_bytes(), password=keymanager.get_key_password()
        )
        kid = key_id_for_public_key(priv.public_key())
        retired = False
        if db_ok and engine is not None:
            factory = make_session_factory(engine)
            with session_scope(factory) as session:
                row = session.scalar(select(SigningKey).where(SigningKey.key_id == kid))
                if row is not None and row.status == "retired":
                    retired = True
        if retired:
            checks.append(
                {
                    "name": "signing_key",
                    "status": "FAIL",
                    "message": f"Signing key {kid} is retired.",
                }
            )
        else:
            checks.append(
                {
                    "name": "signing_key",
                    "status": "PASS",
                    "message": f"Signing key {kid} loads cleanly.",
                }
            )
    except (
        FileNotFoundError,
        keymanager.KeyFilePermissionError,
        SigningError,
        OSError,
    ) as exc:
        checks.append(
            {
                "name": "signing_key",
                "status": "FAIL",
                "message": str(exc),
            }
        )
    finally:
        if engine is not None:
            engine.dispose()

    try:
        settings = get_settings(database_url=raw_url)
        checks.append(
            {
                "name": "config",
                "status": "PASS",
                "message": "MAX_UPLOAD_MB and token TTL settings are valid.",
            }
        )
    except ValueError as exc:
        settings = None
        checks.append(
            {
                "name": "config",
                "status": "FAIL",
                "message": str(exc),
            }
        )

    fe_raw = os.environ.get("ORIGINTRACE_FRONTEND_DIR")
    if fe_raw:
        fe_dir = Path(fe_raw)
        if fe_dir.is_dir() and (fe_dir / "index.html").is_file():
            checks.append(
                {
                    "name": "frontend_dir",
                    "status": "PASS",
                    "message": "Frontend build directory contains index.html.",
                }
            )
        else:
            checks.append(
                {
                    "name": "frontend_dir",
                    "status": "FAIL",
                    "message": "ORIGINTRACE_FRONTEND_DIR does not contain index.html.",
                }
            )
    else:
        checks.append(
            {
                "name": "frontend_dir",
                "status": "PASS",
                "message": "ORIGINTRACE_FRONTEND_DIR is not set.",
            }
        )

    is_prod = os.environ.get("ORIGINTRACE_ENV", "").strip().lower() == "production"
    if settings is not None and is_prod:
        warns: list[str] = []
        if settings.enable_docs:
            warns.append("API docs enabled")
        if not settings.hsts:
            warns.append("HSTS disabled")
        if settings.trust_forwarded_for:
            warns.append("trusting X-Forwarded-For")
        if warns:
            checks.append(
                {
                    "name": "production_settings",
                    "status": "WARN",
                    "message": ", ".join(warns) + ".",
                }
            )
        else:
            checks.append(
                {
                    "name": "production_settings",
                    "status": "PASS",
                    "message": "Production security settings are hardened.",
                }
            )
    else:
        checks.append(
            {
                "name": "production_settings",
                "status": "PASS",
                "message": "Non-production environment.",
            }
        )

    return checks


def _cmd_doctor(args: argparse.Namespace) -> int:
    checks = _doctor_checks()
    has_fail = any(c["status"] == "FAIL" for c in checks)
    if args.json:
        print(json.dumps({"ok": not has_fail, "checks": checks}, indent=2))
    else:
        for c in checks:
            print(f"{c['status']} {c['name']}: {c['message']}")
    return 2 if has_fail else 0


def _cmd_keys_list(args: argparse.Namespace) -> int:
    engine = create_db_engine(get_database_url())
    factory = make_session_factory(engine)
    try:
        with session_scope(factory) as session:
            rows = queries.list_signing_keys(session)
    except SQLAlchemyError:
        print("Error: Could not list signing keys.", file=sys.stderr)
        return 3
    finally:
        engine.dispose()

    if args.json:
        print(json.dumps({"keys": rows}, indent=2))
    else:
        for row in rows:
            print(f"{row['key_id']}  {row['status']}  {row['created_at']}")
    return 0


def _cmd_keys_rotate(args: argparse.Namespace) -> int:
    new_path = Path(args.new_key)
    if new_path.exists():
        print(
            "Error: New key file already exists. Refusing to overwrite.",
            file=sys.stderr,
        )
        return 3

    old_path = Path(args.old_key) if args.old_key else Path(keymanager.get_key_path())
    if not old_path.is_file():
        print("Error: Old signing key file does not exist.", file=sys.stderr)
        return 3

    old_pw: bytes | None = None
    if args.old_password:
        old_pw = getpass.getpass("Enter old private key password: ").encode("utf-8")

    new_pw: bytes | None = None
    if args.new_password:
        p1 = getpass.getpass("Enter new private key password: ")
        p2 = getpass.getpass("Confirm new private key password: ")
        if not p1 or p1 != p2:
            print(
                "Error: New passwords must be non-empty and match.",
                file=sys.stderr,
            )
            return 3
        new_pw = p1.encode("utf-8")

    try:
        old_priv = load_private_key_pem(old_path.read_bytes(), password=old_pw)
    except (SigningError, OSError) as exc:
        print(f"Error: Could not load old signing key: {exc}", file=sys.stderr)
        return 3

    old_key_id = key_id_for_public_key(old_priv.public_key())

    engine = create_db_engine(get_database_url())
    factory = make_session_factory(engine)
    try:
        with session_scope(factory) as session:
            new_key_id = keymanager.rotate_signing_key(
                session, old_key_id, new_path, new_password=new_pw
            )
    except (
        keymanager.KeyManagerError,
        FileExistsError,
        OSError,
        SQLAlchemyError,
    ) as exc:
        print(f"Error: Could not rotate signing key: {exc}", file=sys.stderr)
        return 3
    finally:
        engine.dispose()

    print(f"Retired key ID: {old_key_id}")
    print(f"New key ID: {new_key_id}")
    print(f"New key written: {new_path}")
    print("Set SIGNING_KEY_PATH to the new key file and restart the server.")
    return 0


def prune(
    session,
    now: datetime,
    tokens: bool,
    log_days: int | None,
    apply: bool,
) -> dict[str, int]:
    """Count or delete expired/revoked tokens and old verification logs."""
    if not tokens and log_days is None:
        raise ValueError("Specify at least one of --tokens or --logs-older-than.")
    if log_days is not None and (
        isinstance(log_days, bool)
        or not isinstance(log_days, int)
        or not (1 <= log_days <= 3650)
    ):
        raise ValueError("--logs-older-than must be between 1 and 3650 days.")

    now_str = auth_repository.utc_str(now)
    token_count = 0
    log_count = 0

    if tokens:
        tok_cond = or_(
            AuthToken.revoked_at.is_not(None),
            AuthToken.expires_at <= now_str,
        )
        if apply:
            res = session.execute(delete(AuthToken).where(tok_cond))
            token_count = int(res.rowcount or 0)
        else:
            token_count = int(
                session.scalar(
                    select(func.count()).select_from(AuthToken).where(tok_cond)
                )
                or 0
            )

    if log_days is not None:
        cutoff_str = auth_repository.utc_str(now - timedelta(days=log_days))
        log_cond = VerificationLog.created_at < cutoff_str
        if apply:
            res = session.execute(delete(VerificationLog).where(log_cond))
            log_count = int(res.rowcount or 0)
        else:
            log_count = int(
                session.scalar(
                    select(func.count()).select_from(VerificationLog).where(log_cond)
                )
                or 0
            )

    return {"tokens": token_count, "logs": log_count}


def _cmd_prune(args: argparse.Namespace) -> int:
    engine = create_db_engine(get_database_url())
    factory = make_session_factory(engine)
    try:
        with session_scope(factory) as session:
            counts = prune(
                session,
                now=datetime.now(timezone.utc),
                tokens=args.tokens,
                log_days=args.logs_older_than,
                apply=args.apply,
            )
    except (ValueError, SQLAlchemyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    finally:
        engine.dispose()

    print(f"Tokens: {counts['tokens']}")
    print(f"Verification logs: {counts['logs']}")
    print(f"Mode: {'applied' if args.apply else 'dry-run'}")
    return 0


def add_ops_subcommands(subparsers: argparse._SubParsersAction) -> None:
    """Register operational subcommands (audit, backup, restore-check)."""
    audit_p = subparsers.add_parser(
        "audit", help="Run a read-only provenance and integrity audit."
    )
    audit_p.add_argument(
        "--json", action="store_true", help="Output audit report as JSON."
    )
    audit_p.add_argument(
        "--limit", type=int, default=None, help="Maximum records to check."
    )
    audit_p.set_defaults(func=_cmd_audit)

    backup_p = subparsers.add_parser(
        "backup", help="Create a consistent SQLite backup with a manifest."
    )
    backup_p.add_argument("--out", required=True, help="Destination backup directory.")
    backup_p.add_argument(
        "--include-key",
        action="store_true",
        help="Include the signing key in the backup directory.",
    )
    backup_p.set_defaults(func=_cmd_backup)

    restore_p = subparsers.add_parser(
        "restore-check",
        help="Non-destructively verify a backup directory and audit its database.",
    )
    restore_p.add_argument("backup_dir", help="Path to the backup directory.")
    restore_p.set_defaults(func=_cmd_restore_check)

    doctor_p = subparsers.add_parser(
        "doctor",
        help="Run read-only environment, database, and key readiness checks.",
    )
    doctor_p.add_argument(
        "--json", action="store_true", help="Output doctor checks as JSON."
    )
    doctor_p.set_defaults(func=_cmd_doctor)

    keys_p = subparsers.add_parser("keys", help="Manage server signing keys.")
    keys_sub = keys_p.add_subparsers(dest="keys_command", required=True)

    keys_list_p = keys_sub.add_parser("list", help="List signing keys in database.")
    keys_list_p.add_argument("--json", action="store_true", help="Output as JSON.")
    keys_list_p.set_defaults(func=_cmd_keys_list)

    keys_rot_p = keys_sub.add_parser(
        "rotate", help="Rotate the active signing key to a new key file."
    )
    keys_rot_p.add_argument(
        "--new-key", required=True, help="Output path for the new private key."
    )
    keys_rot_p.add_argument("--old-key", help="Path to the current active key.")
    keys_rot_p.add_argument(
        "--old-password", action="store_true", help="Prompt for old key password."
    )
    keys_rot_p.add_argument(
        "--new-password", action="store_true", help="Prompt for new key password."
    )
    keys_rot_p.set_defaults(func=_cmd_keys_rotate)

    prune_p = subparsers.add_parser(
        "prune",
        help="Prune expired/revoked tokens and old verification logs.",
    )
    prune_p.add_argument(
        "--tokens",
        action="store_true",
        help="Prune expired or revoked auth tokens.",
    )
    prune_p.add_argument(
        "--logs-older-than",
        type=int,
        default=None,
        metavar="DAYS",
        help="Prune verification logs older than DAYS (1-3650).",
    )
    prune_p.add_argument(
        "--apply",
        action="store_true",
        help="Delete matching rows (default is dry-run).",
    )
    prune_p.set_defaults(func=_cmd_prune)
