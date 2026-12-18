# OriginTrace Deployment Guide

## What the Container Contains

The production Docker image (`origintrace:0.1.0`) is built in two stages:

1. **Frontend build stage**: Installs npm dependencies with `npm ci` and builds the static React bundle (`dist/`) with `assetsInlineLimit: 0` and `sourcemap: false`.
2. **Runtime stage**: Installs the `origintrace` Python package into a `python:3.12-slim-bookworm` image running as non-root user `10001`. It serves the FastAPI API under `/api` and the built frontend static files at `/` on port `8000`.

The container image contains no signing keys, no database, and no `.env` files.

---

## First Run

Build the image, generate a signing key in the persistent `/data` volume, and start the service:

```bash
docker compose build
docker compose run --rm app python -m origintrace keygen --key /data/keys/signing_key.pem
docker compose up -d
```

Then open `http://127.0.0.1:8000` in your browser.

---

## Where Data Lives

The named Docker volume `origintrace-data` (mounted at `/data`) stores both:

- The SQLite database (`/data/origintrace.db`)
- The Ed25519 signing key pair (`/data/keys/signing_key.pem` and `signing_key.pub.pem`)

**Back up and protect this volume.** Losing the signing key means new records can no longer be signed with the same key identity, and anyone who obtains the private key can sign records as this server.

---

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `ORIGINTRACE_ENV` | `production` (in Docker) | Environment name. |
| `ORIGINTRACE_ENABLE_DOCS` | `false` in production, else `true` | Enable `/api/docs`, `/api/redoc`, and `/api/openapi.json`. |
| `ORIGINTRACE_FRONTEND_DIR` | `/app/frontend-dist` (in Docker) | Path to built frontend `dist/` directory. |
| `DATABASE_URL` | `sqlite:////data/origintrace.db` (in Docker) | SQLAlchemy database URL. |
| `SIGNING_KEY_PATH` | `/data/keys/signing_key.pem` (in Docker) | Path to Ed25519 private key PEM. |
| `ORIGINTRACE_AUTO_KEYGEN` | `false` | If `true`, generates a key automatically on first boot when missing. |
| `ORIGINTRACE_ALLOW_REMOTE` | `true` (in Docker) | Allow binding to non-loopback hosts such as `0.0.0.0`. |
| `ORIGINTRACE_HSTS` | `false` | Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`. |
| `ORIGINTRACE_PUBLIC_REGISTRANT` | `show` | Show (`show`) or redact (`hide`) `registered_by` in public verification responses. |
| `ORIGINTRACE_TOKEN_TTL_HOURS` | `24` | Bearer token lifetime in hours (`1` to `720`). |
| `ORIGINTRACE_TRUST_FORWARDED_FOR` | `false` | Trust the first valid IP in `X-Forwarded-For` for rate limiting. |
| `ORIGINTRACE_RATE_LIMIT_ENABLED` | `true` | Enable in-memory sliding-window rate limiting. |
| `MAX_UPLOAD_MB` | `20` | Maximum upload size in MiB (`1` to `100`). |

---

## Putting It Behind HTTPS

The application server does not terminate TLS. In any real deployment, place it behind a reverse proxy (such as Caddy or Nginx) that terminates HTTPS:

- Enable `ORIGINTRACE_HSTS=true` **only after** HTTPS is working end-to-end.
- Enable `ORIGINTRACE_TRUST_FORWARDED_FOR=true` **only** behind a reverse proxy you control that overwrites `X-Forwarded-For`.

---

## Scaling Limits

OriginTrace V1 is designed as a **single instance**:

- SQLite is intended for single-server use.
- Rate limits are stored in-memory per process and are not shared across multiple workers or replicas.

---

## Updating

To update to a new release, rebuild the image and restart the container. Alembic migrations run automatically on startup via `origintrace.serve`:

```bash
docker compose build
docker compose up -d
```

---

## Security Checklist

- Serve exclusively over HTTPS in production.
- Keep `docker-compose.yml` bound to `127.0.0.1` when a local reverse proxy forwards traffic.
- Back up the `origintrace-data` volume securely and never commit `.pem`, `.key`, or `.db` files.
- Keep `ORIGINTRACE_ENABLE_DOCS=false` in production unless interactive API docs are intentionally exposed.

---

## Audit and backups

OriginTrace provides three operational CLI commands:

```bash
python -m origintrace audit [--json] [--limit N]
python -m origintrace backup --out DIR [--include-key]
python -m origintrace restore-check BACKUP_DIR
```

- **Scheduled audits**: Run `origintrace audit` periodically to perform a read-only check of stored signing keys, record hashes, Ed25519 signatures, parent links, and head version chains.
- **SQLite WAL mode and backups**: File-backed SQLite databases enable `PRAGMA journal_mode=WAL` (creating `-wal` and `-shm` sidecar files) unless `ORIGINTRACE_SQLITE_WAL=false`. Never copy a live `.db` file directly with `cp`; use `origintrace backup`, which uses the SQLite online backup API, verifies `PRAGMA integrity_check`, and writes a `MANIFEST.json`.
- **Backup before updates and verify restores**: Always run `origintrace backup` before upgrading and verify the archive non-destructively with `origintrace restore-check`.
- **Private key protection**: By default, `backup` excludes the signing private key. Passing `--include-key` copies the private key into `DIR/key/` with restrictive permissions (`0o600` on POSIX); protect that backup directory with the same care as the private key itself.

---

## Operations commands

- **Liveness vs. readiness**: `GET /health` is a lightweight liveness probe (`{"status": "ok"}`). `GET /health/ready` checks database connectivity, head migration revision, and signing key loading, returning `200 {"status": "ready"}` or `503 {"status": "not_ready"}` with no internal details.
- **Read-only diagnostics (`doctor`)**:
  ```bash
  python -m origintrace doctor [--json]
  ```
  Checks Python version, database reachability/revision, signing key presence/permissions/status, `MAX_UPLOAD_MB`/`ORIGINTRACE_TOKEN_TTL_HOURS`, `ORIGINTRACE_FRONTEND_DIR`, and production hardening flags without modifying anything.
- **Key management (`keys list`, `keys rotate`)**:
  ```bash
  python -m origintrace keys list [--json]
  python -m origintrace keys rotate --new-key keys/signing_key_v2.pem
  ```
  Rotation Procedure:
  1. Run `origintrace backup` first.
  2. Run `origintrace keys rotate --new-key <new_path>` to generate a new Ed25519 key (`0o600`), register it as `active`, and mark the old key `retired`.
  3. Update `SIGNING_KEY_PATH` to `<new_path>` and restart the server. Records signed before rotation continue to verify against the retired public key.
- **Retention (`prune`)**:
  ```bash
  python -m origintrace prune --tokens --logs-older-than 90 [--apply]
  ```
  Runs in dry-run mode by default (prints counts only). Pass `--apply` to delete expired/revoked auth tokens and verification logs older than the specified days. Provenance records, users, and signing keys are never touched.


