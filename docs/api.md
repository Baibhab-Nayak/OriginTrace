# OriginTrace HTTP API

## Running the API

Run database migrations first, then start Uvicorn with the application factory:

```bash
python -m alembic upgrade head
uvicorn origintrace.api.main:create_app --factory --reload
```

Interactive OpenAPI documentation is available at `/docs` (and the schema at `/openapi.json`) when the server is running.

---

## Configuration

All environment variables are read at runtime (never at import time):

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./origintrace.db` | SQLAlchemy database URL. |
| `ORIGINTRACE_TOKEN_TTL_HOURS` | `24` | Bearer token lifetime in hours (`1` to `720`). |
| `ORIGINTRACE_CORS_ORIGINS` | `""` (disabled) | Comma-separated `http://` or `https://` origins (`*` is rejected). |
| `ORIGINTRACE_ENV` | `"development"` | Environment label. |
| `MAX_UPLOAD_MB` | `20` | Maximum image upload size in MiB (`1` to `100`). |
| `ORIGINTRACE_PUBLIC_REGISTRANT` | `"show"` | Controls whether `registered_by` is shown (`"show"`) or redacted (`"hide"`) in public verification responses. |
| `ORIGINTRACE_TRUST_FORWARDED_FOR` | `"false"` | Whether to read client IP from the first valid IP in `X-Forwarded-For`. |
| `ORIGINTRACE_RATE_LIMIT_ENABLED` | `"true"` | Enables (`"true"`) or disables (`"false"`) in-memory rate limiting. |

---

## Authentication

- **Register (`POST /auth/register`)**: Creates a user account with a normalized (stripped, lowercase) email and a scrypt-hashed password.
- **Login (`POST /auth/login`)**: Verifies email and password, deletes that user's expired tokens, generates a cryptographically random bearer token (`secrets.token_urlsafe`), stores only its SHA-256 hash in `auth_tokens`, and returns the raw token once with `expires_at` (`token_ttl_hours` ahead).
- **Bearer Auth (`Authorization: Bearer <token>`)**: Protected endpoints hash the presented token with SHA-256 and check that it exists, is not revoked, and has not expired.
- **Logout (`POST /auth/logout`)**: Revokes only the presented token; other active tokens for the same user remain valid.

---

## Error Format

All errors return JSON in this structure:

```json
{
  "error": {
    "code": "validation_error",
    "message": "The request was invalid."
  }
}
```

Validation errors (`422`) include `"fields": [{"field": "...", "problem": "..."}]` without echoing submitted input values.

---

## Security Notes

- Passwords are validated (`10`–`128` characters, no NUL bytes, not whitespace-only, not equal to email) and hashed with `hashlib.scrypt` and a fresh random salt.
- Login returns the identical `401` status and message (`"Incorrect email or password."`) for both unknown emails and wrong passwords, running `dummy_verify` on unknown emails.
- `POST /auth/register` returns `409` if an email is already registered (a known trade-off that reveals account existence at signup).
- Login rate limiting is not implemented yet and will be added in a later step.
- Always deploy behind HTTPS in any real environment so bearer tokens and passwords are encrypted in transit.

---

## Endpoints (Current Stage)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` | No | Service status and version. |
| `POST` | `/auth/register` | No | Create a new user account. |
| `POST` | `/auth/login` | No | Exchange credentials for a bearer token. |
| `POST` | `/auth/logout` | Bearer | Revoke the current bearer token. |
| `GET` | `/auth/me` | Bearer | Return the current user's profile. |
| `POST` | `/records` | Bearer | Upload and register an original image. |
| `POST` | `/records/{record_id}/versions` | Bearer | Upload and register a derived version. |
| `GET` | `/records/{record_id}` | Bearer | Fetch (or download) a user's own envelope. |
| `GET` | `/records/{record_id}/history` | Bearer | Verify and return a user's record chain. |
| `GET` | `/me/records` | Bearer | List paginated record summaries for the user. |
| `POST` | `/verify` | No | Upload a file to verify against stored records. |
| `POST` | `/verify/hash` | No | Verify a client-computed SHA-256 fingerprint. |
| `POST` | `/verify/record` | No | Verify a file against a downloaded envelope. |
| `GET` | `/keys/{key_id}` | No | Fetch a registered Ed25519 public key. |

---

## Uploading and Size Limits

- Maximum upload size is controlled by `MAX_UPLOAD_MB` (default `20` MiB, allowed range `1` to `100`).
- Pure ASGI `BodySizeLimitMiddleware` checks `Content-Length` before buffering and counts streamed bytes for chunked requests, returning `413` (`payload_too_large`) if exceeded.
- Client-supplied filenames and `Content-Type` headers are ignored; uploads are streamed to random temporary filenames (no extension) and deleted immediately when the request finishes (even on error).

---

## Registering and Versioning Records

- `POST /records` registers a new original image (`JPEG`, `PNG`, or `WebP`; other types return `415`).
- `POST /records/{record_id}/versions` extends an existing record owned by the caller with a derived `relationship`.
- Ownership checks on `/records/{record_id}` and `/records/{record_id}/history` return the identical `404` (`"Record not found."`) whether the record does not exist or belongs to another user.

---

## Public Verification

- **`POST /verify`**: Hashes an uploaded file in memory (any file type is accepted) and checks it against all stored records and their version histories.
- **`POST /verify/hash`**: Accepts a browser-computed `file_sha256` so the file itself never leaves the user's device.
- **`POST /verify/record`**: Verifies an uploaded file against a downloaded `.origintrace.json` envelope using the server's registered public key (without checking version history or writing to `verification_logs`).
- Outcomes (`exact_match`, `no_match`, `insufficient_provenance`) include the three standard limitations. `registered_by` is a free-text label chosen by the registrant and can be hidden globally via `ORIGINTRACE_PUBLIC_REGISTRANT=hide`.

---

## Keys

- `GET /keys/{key_id}` returns the public Ed25519 PEM, status (`active` or `retired`), and creation timestamp for any 16-character lowercase hex key ID registered on the server.

---

## Rate Limiting

In-memory sliding-window rate limits are enforced per process (limits reset on restart and are not shared across multiple worker processes):

| Bucket | Default Limit | Window (seconds) |
| --- | --- | --- |
| `login_ip` | `10` | `300` |
| `login_email_failures` | `5` | `900` |
| `register_ip` | `5` | `3600` |
| `verify_ip` | `60` | `60` |
| `records_user` | `60` | `3600` |

- `ORIGINTRACE_TRUST_FORWARDED_FOR` defaults to `false`; enable it only when running behind a trusted reverse proxy that overwrites `X-Forwarded-For`.
- Failed logins increment `login_email_failures` keyed by a truncated SHA-256 of the normalized email, locking out further attempts (`429`) until the window expires or a successful login resets the counter (a known trade-off against brute-force attacks).

---

## Signing Key Notes

- The server's Ed25519 signing key is loaded lazily on first use and cached on `app.state`.
- If you configure a new `SIGNING_KEY_PATH` (or rotate keys externally), restart the server process (or clear the cached signer) for the new key path to take effect.

---

## Local Development

Start a local development server with one command from the project root:

```bash
python scripts/dev_server.py
```

By default this creates `.devdata/` (containing `origintrace.db` and `keys/signing_key.pem`), runs Alembic migrations to head, and serves the API at `http://127.0.0.1:8000` (with interactive docs at `/docs`). The generated signing key is for local development only.

---

## Production Mode

For single-server production deployments serving both the API (under `/api`) and the built frontend bundle, use `python -m origintrace.serve` or the Docker image described in [deployment.md](deployment.md).

---

## Request IDs and logging

- Every HTTP response includes an `X-Request-ID` header. If the client sends a valid `X-Request-ID` matching `^[A-Za-z0-9_-]{8,64}$`, it is echoed back; otherwise a new UUID hex ID is generated.
- Access logs are emitted as JSON lines on the `origintrace.access` logger with `method`, `path` (no query string), `status`, `duration_ms`, and `request_id`.
- Headers, query strings, cookies, request bodies, client IP addresses, tokens, passwords, private keys, and exception messages are never logged.
- Set `ORIGINTRACE_LOG_LEVEL` to `DEBUG`, `INFO`, `WARNING`, or `ERROR` (default `INFO`).

---

## Listing Public Keys

- `GET /keys` (public, rate-limited with `verify_ip`) returns `{"keys": [{"key_id", "algorithm": "Ed25519", "status", "created_at"}]}` newest first, without PEMs. Fetch an individual PEM with `GET /keys/{key_id}`.

---

## Account Security, Readiness, Bundles, and Search

- `POST /auth/password` (Bearer): changes the caller's password (`current_password`, `new_password`), revokes all other active tokens while keeping the current session, and returns `204` (`403` on wrong current password, `422` on weak/identical password).
- `POST /auth/logout-all` (Bearer): revokes every active token for the caller, including the current one (`204`).
- `GET /health/ready` (public): returns `200 {"status": "ready"}` when DB, head migration, and signing key are ready, else `503 {"status": "not_ready"}`.
- `GET /records/{record_id}/bundle` (Bearer, owner only): downloads a deterministic `<uuid>.chain.zip` containing the chain's signed envelopes, public keys, `VERIFY.txt`, and `MANIFEST.json`.
- `GET /me/records` accepts optional `q` (4–64 lowercase hex SHA-256 prefix) and `relationship` filters.



