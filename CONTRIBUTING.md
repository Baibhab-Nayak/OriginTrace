# Contributing to OriginTrace

Thank you for your interest in contributing to OriginTrace.

Repository: [https://github.com/Baibhab-Nayak/OriginTrace](https://github.com/Baibhab-Nayak/OriginTrace)

## Development Setup

1. Create and activate a Python 3.11+ virtual environment, then install the package with dev extras:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e ".[dev]"
   ```

2. If working on the web interface, install Node.js 20+ dependencies:

   ```bash
   cd frontend
   npm install
   cd ..
   ```

## Running Checks

Before opening a pull request, run the full check suites:

- Python lint, formatting, and tests:
  ```bash
  python scripts/check.py
  ```
- Frontend lint, typecheck, tests, and production build:
  ```bash
  cd frontend && npm run check
  ```
- Full release readiness check (including secret scanning):
  ```bash
  python scripts/release_check.py
  ```

## Code Style

- **Python**: Formatted with `black` (line length 88) and linted with `ruff` (`E`, `F`, `I`). Keep `src/origintrace/core/` pure (no imports from `db`, `api`, `keymanager`, `service`, `versions`, or `security`).
- **TypeScript / React**: Strict TypeScript (`noUncheckedIndexedAccess`), ESLint, CSS Modules, and no external UI frameworks or runtime analytics.
- **Security**: Never commit private keys (`.pem`, `.key`), `.env` files, or SQLite databases. Never log passwords, tokens, private keys, or database URLs.

## Pull Requests

1. Keep changes focused and include tests for new behaviour or bug fixes.
2. Ensure `python scripts/check.py` and `npm run check` pass without errors.
3. Update relevant documentation in `docs/` when changing public behaviour or configuration.
