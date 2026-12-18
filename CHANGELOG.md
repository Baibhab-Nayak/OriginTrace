# Changelog

All notable changes to OriginTrace are documented in this file.

## [0.1.0] - Unreleased

### Added
- **Core provenance engine** (`origintrace.core`):
  - Streaming SHA-256 file and byte hashing (`hashing.py`).
  - Safe image metadata extraction for JPEG, PNG, and WebP with GPS stripping (`metadata.py`).
  - Deterministic canonical JSON serialization (`canonical.py`).
  - Ed25519 key generation, PEM serialization, signing, and verification (`signing.py`).
  - Signed provenance record building (`records.py`), file verification (`verify.py`), and version chain verification (`chain.py`).
- **CLI** (`origintrace.cli`): `keygen`, `register`, and `verify` subcommands.
- **Database & Migrations** (`origintrace.db`): SQLAlchemy 2.0 models, SQLite foreign-key enforcement, repositories, and Alembic migrations (`0001_initial_schema`, `0002_auth_tokens`).
- **Application Services** (`origintrace.keymanager`, `origintrace.service`, `origintrace.versions`, `origintrace.security`): Key lifecycle management, provenance registration/verification services, version lineage tracking, and scrypt password hashing with bearer tokens.
- **HTTP API** (`origintrace.api`): FastAPI endpoints for authentication, record registration, version creation, verification (file, hash, and record), key lookup, upload size limits, rate limiting, and security headers.
- **Web Interface** (`frontend/`): React + TypeScript + Vite SPA for verifying files/hashes/records, registering images, inspecting record histories, and managing accounts.
- **Production Serving & Docker**: Combined API + static SPA server (`origintrace.serve`), `Dockerfile`, `docker-compose.yml`, and `docs/deployment.md`.
- **Release Tooling**: Secret scanner (`scripts/scan_secrets.py`), clean review bundle builder (`scripts/make_review_bundle.py`), pre-release check runner (`scripts/release_check.py`), and GitHub Actions CI workflow.
- **CLI Version Chains & Independent Chain Verifier**: `origintrace register --parent ... --relationship ...`, `origintrace chain`, and `docs/examples/verify_chain_independent.py`.
- **Operations & Hardening**: SQLite WAL/busy_timeout pragmas, read-only `origintrace audit`, online SQLite `origintrace backup` & `origintrace restore-check`, and structured JSON access logging with `X-Request-ID`.
- **Web UI Polish**: Public `/keys` and `/how-it-works` pages, `ErrorBoundary`, `OfflineBanner`, print stylesheet, and SVG favicon.
- **Test-Quality Tooling & Guides**: `scripts/coverage_gate.py`, `scripts/mutation_smoke.py`, `scripts/demo_all.py`, `scripts/final_check.py`, `docs/walkthrough.md`, and `docs/REVIEW_GUIDE.md`.
- **Account Security, Readiness, Operations & Bundles**: `POST /auth/password`, `POST /auth/logout-all`, `/account` UI, `GET /health/ready`, `origintrace doctor`, `origintrace keys list`/`rotate`, `origintrace prune`, `GET /records/{id}/bundle`, `GET /me/records` search filters, `scripts/security_lint.py`, `tests/test_fuzz.py`, and `scripts/check_frontend_build.py`.
