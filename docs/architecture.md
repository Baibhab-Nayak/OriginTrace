# OriginTrace Architecture

## Overview

OriginTrace is organized into three main parts:

1. **Verification Engine & Record System (`src/origintrace/core/`)**: Pure domain logic for SHA-256 fingerprinting, image validation and safe EXIF extraction, deterministic canonical JSON, Ed25519 signing/verification, provenance record construction, and version-chain verification.
2. **Persistence & Key Lifecycle (`src/origintrace/db/`, `src/origintrace/keymanager.py`, `src/origintrace/service.py`, `src/origintrace/versions.py`)**: SQLAlchemy 2.0 models, Alembic migrations, repository helpers, key rotation/integrity checks, and transactional service workflows.
3. **Web App & CLI (`src/origintrace/api/`, `src/origintrace/cli.py`)**: A FastAPI HTTP API with body-size limits, rate limiting, bearer token auth, and a command-line tool.

---

## Package Map

### Top-Level Modules (`src/origintrace/`)
- `__init__.py` — Defines the package `__version__`.
- `__main__.py` — Entry point for `python -m origintrace`.
- `cli.py` — Command-line tool (`keygen`, `register`, `verify`).
- `keymanager.py` — Server Ed25519 key loading, integrity checks, and key rotation.
- `security.py` — Stdlib-only scrypt password hashing and bearer token helpers.
- `service.py` — High-level file registration and verification workflows.
- `versions.py` — Derived version registration and database-backed chain verification.

### Core Engine (`src/origintrace/core/`)
- `hashing.py` — Chunked SHA-256 hashing for bytes, streams, and files.
- `metadata.py` — Pillow-based image validation (`JPEG`, `PNG`, `WEBP`) and GPS-stripped EXIF extraction.
- `canonical.py` — Deterministic UTF-8 canonical JSON serialization.
- `signing.py` — Ed25519 key generation, PEM serialization, signing, and signature verification.
- `records.py` — Provenance record construction (`SCHEMA_VERSION = 1`) and envelope signing.
- `verify.py` — File and hash verification against a signed provenance envelope.
- `chain.py` — Pure verification of oldest-first provenance version chains.

### Database Layer (`src/origintrace/db/`)
- `models.py` — SQLAlchemy 2.0 ORM tables (`users`, `signing_keys`, `records`, `verification_logs`, `auth_tokens`).
- `session.py` — Engine creation (with SQLite `PRAGMA foreign_keys=ON`), session factory, and `session_scope`.
- `repository.py` — User, signing key, provenance envelope, and verification log persistence.
- `auth_repository.py` — Bearer token hash storage, lookup, revocation, and expiry cleanup.
- `queries.py` — Read-only ownership checks and paginated record summaries.
- `migrate.py` — Programmatic Alembic upgrade, downgrade, and revision helpers.
- `migrations/` — Alembic environment (`env.py`) and versioned schema migrations (`0001`, `0002`).

### HTTP API (`src/origintrace/api/`)
- `main.py` — `create_app()` factory with lifespan migration check, security headers, CORS, and body-size middleware.
- `settings.py` — Call-time environment configuration with redacted database URL repr.
- `errors.py` — Uniform JSON error shape and exception handlers.
- `schemas.py` — Strict Pydantic request and response schemas.
- `limits.py` — Pure ASGI `BodySizeLimitMiddleware`.
- `uploads.py` — Random-named temp file streaming and in-memory upload hashing.
- `validation.py` — Unicode NFC normalization and control/bidi character filtering (`clean_label`).
- `deps.py` — FastAPI dependencies for sessions, Bearer auth, cached `Signer`, and rate limits.
- `ratelimit.py` — Thread-safe, memory-bounded in-memory sliding-window `RateLimiter`.
- `verification.py` — Public verification formatting with history and registrant visibility.
- `routes_health.py` — `GET /health`.
- `routes_auth.py` — `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`.
- `routes_records.py` — Authenticated `/records/*` and `/me/records` endpoints.
- `routes_verify.py` — Public `/verify*` and `/keys/{key_id}` endpoints.

---

## Data Flow

### Registering a File
1. `BodySizeLimitMiddleware` enforces the upload size cap before buffering.
2. `uploads.save_upload_to_temp` streams the upload into a request-scoped temporary directory under a random filename (ignoring client filenames and content types).
3. `validation.clean_label` normalizes and validates `registered_by` and `note`.
4. `metadata.extract_image_metadata` validates the image via Pillow (`Image.verify()`) and strips all GPS EXIF values; `hashing.sha256_file` computes the SHA-256 digest.
5. `records.create_signed_record` builds the 12-field record, serializes it with `canonical_json_bytes`, computes `record_hash`, and signs the canonical bytes with the server's Ed25519 private key.
6. `service.register_file` self-verifies the envelope and persists it in `records`; the temporary upload directory is deleted when the request completes.

### Verifying a File
1. `uploads.hash_upload` streams the uploaded bytes through SHA-256 in memory without writing the file to disk (or `POST /verify/hash` accepts a browser-computed SHA-256 directly).
2. `repository.find_envelopes_by_file_hash` looks up matching envelopes.
3. For each match, `keymanager.verify_stored_envelope` loads the public key for `public_key_id`, checks its integrity, recomputes `record_hash`, and verifies the Ed25519 signature.
4. For `exact_match` results, `versions.verify_record_chain` walks the parent chain and verifies every ancestor signature and parent hash link.
5. `repository.log_verification` records only the submitted SHA-256, matched `record_id` (if any), and outcome.

---

## What Is Stored and What Is Never Stored

- **Stored**: User email and scrypt password hash, SHA-256 hashes of bearer tokens, public Ed25519 key PEMs and status, signed provenance JSON envelopes, and verification logs containing only the submitted SHA-256 hash, matched `record_id`, and outcome.
- **Never stored**: Uploaded image files, client filenames, raw passwords, raw bearer tokens, private keys in the database, or GPS EXIF coordinates.

---

## Trust Model

- Records are signed by the server's Ed25519 private key (`keymanager.load_signer`).
- A valid signature proves that the record was issued by the holder of that key and has not been altered since signing; it does **not** prove that the image's visual content is true or unedited prior to registration.
- When a key is rotated (`keymanager.rotate_signing_key`), the old key is marked `retired` so it can no longer sign new records, while existing records signed by that retired key still verify with an explicit retired-key notice.

---

## Record Chain

Derived versions (`edit`, `crop`, `resize`, `composite`, `ai_edit`, `other`) store both `parent_record_id` and `parent_record_hash` (the SHA-256 of the parent's canonical JSON) inside the signed `record`, creating a verifiable parent-linked history.

---

## Dependency Rules

- `src/origintrace/core/` is pure and imports nothing from `db`, `keymanager`, `service`, `versions`, `security`, or `api`.
- `src/origintrace/security.py` imports only the Python standard library.
- `src/origintrace/db/` may import from `core`.
- `src/origintrace/keymanager.py` may import from `core` and `db`.
- `src/origintrace/service.py` and `src/origintrace/versions.py` may import from `core`, `db`, and `keymanager`.
- `src/origintrace/api/` may import from all internal layers.
