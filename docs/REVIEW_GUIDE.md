# OriginTrace Reviewer Guide

This guide helps an independent reviewer inspect OriginTrace's security-critical code, build a clean review bundle, and run all verification suites.

## What to read first

1. [README.md](../README.md) — project scope and explicit non-goals.
2. [docs/architecture.md](architecture.md) — layer boundaries (`core` has zero imports from `db`, `api`, or `keymanager`).
3. [docs/record-format.md](record-format.md) and [docs/version-history.md](version-history.md) — canonical JSON, signing envelope, and chain rules.
4. [docs/threat-model.md](threat-model.md) — trust boundaries, attacker assumptions, and known limitations.

## How to build the review bundle

Generate a deterministic, secret-free archive of the repository:

```bash
python scripts/make_review_bundle.py --out review-bundle.zip
```

The bundle excludes `.git/`, virtual environments (`.venv/`), caches, `node_modules/`, `frontend/dist/`, `.env` files, private keys (`keys/`, `*.pem`, `*.key`), SQLite databases (`*.db`, `*.db-wal`, `*.db-shm`), and generated reports or zip archives.

## Security-critical files

| File | What to look for |
| --- | --- |
| `src/origintrace/core/canonical.py` | Deterministic canonical JSON (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`), rejection of non-string keys, `NaN`/`Infinity`, surrogates, and circular references. |
| `src/origintrace/core/signing.py` | Uses only the `cryptography` library for Ed25519; no custom crypto; `O_CREAT \| O_EXCL` with `0o600` when writing private keys; never logs or raises key material. |
| `src/origintrace/core/records.py` | Exact 12-key record schema, UTC timestamp formatting, parent envelope validation, and signing canonical record bytes. |
| `src/origintrace/core/verify.py` | Verification outcome logic (`exact_match`, `no_match`, `insufficient_provenance`) and separation of integrity vs. truthfulness. |
| `src/origintrace/core/chain.py` | Chain ordering, recomputed parent hash checks, timestamp monotonicity, depth limit (`100`), and withholding fields on untrusted links. |
| `src/origintrace/db/repository.py` | `save_envelope` validation, duplicate `(user_id, file_sha256)` enforcement, and plain dict return values. |
| `src/origintrace/db/account_repository.py` | Password hash updates and revoking all other session tokens on password change. |
| `src/origintrace/bundle.py` | Deterministic history bundle export containing only signed records, public keys, and `MANIFEST.json` (no images or private keys). |
| `src/origintrace/keymanager.py` | Active vs. retired key enforcement, public key integrity checks against `key_id`, and key file permission checks. |
| `src/origintrace/security.py` | `scrypt` password hashing parameters, constant-time token/hash comparison, and SHA-256 token hashing. |
| `src/origintrace/api/deps.py` & `src/origintrace/api/routes_auth.py` | Bearer token extraction, constant-time auth checks, login throttling, password change, logout-all, and generic error messages. |
| `src/origintrace/api/limits.py` & `src/origintrace/api/uploads.py` | Pure ASGI `BodySizeLimitMiddleware`, streaming byte counters, random temp filenames, and guaranteed cleanup. |
| `src/origintrace/api/routes_records.py` | Ownership checks returning identical `404` responses for missing vs. unowned records, bundle export, search filtering, and input cleaning. |
| `src/origintrace/api/routes_verify.py` | Public verification endpoints and `GET /keys` returning metadata without private key material. |
| `src/origintrace/api/serve.py` | Static SPA serving, path traversal / NUL / backslash / dotfile rejection, `Cache-Control`, and security headers. |
| `src/origintrace/audit.py` & `src/origintrace/ops_cli.py` | Read-only `audit_database` and `doctor`, online SQLite `backup`, non-destructive `restore-check`, `keys list`/`rotate`, and `prune`. |

## Review questions

- Can any input cause two different records to serialize to the same canonical bytes in `src/origintrace/core/canonical.py`?
- Can a record verify under a key other than the `public_key_id` named in the envelope?
- Can one authenticated user read or append a version to another user's record?
- Can an uploaded file escape the dedicated temporary directory or remain on disk after an error?
- Can any API response, exception message, or log line leak a filesystem path, private key, password hash, token, or database URL?

## How to run every check

```bash
python scripts/final_check.py --mutation
cd frontend && npm run check
python scripts/mutation_smoke.py --max 30
```

## Known limitations

- OriginTrace **does not detect** fake, staged, or AI-generated images.
- An exact match means a file is byte-identical to a registered file, not that its content is true.
- Re-saving, re-compressing, stripping metadata, or cropping changes the SHA-256 hash and produces `no_match` unless registered as a new version.
- Version relationships are self-declared; unregistered edits are invisible.
- OriginTrace V1 is a pre-release prototype, **not for evidentiary** use.
