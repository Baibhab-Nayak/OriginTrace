
# OriginTrace

OriginTrace is an open-source image provenance and verification platform. It registers images by their SHA-256 fingerprint, creates Ed25519-signed provenance records, tracks declared version lineages, and verifies submitted files against those records.

## What it is

OriginTrace provides a cryptographic chain of custody for digital image files:

- **Fingerprinting**: Computes SHA-256 hashes of image files without modifying them.
- **Metadata extraction**: Reads technical image attributes (format, dimensions, color mode, and non-sensitive EXIF fields) while stripping GPS coordinates and binary blobs.
- **Signed provenance records**: Serializes records into deterministic canonical JSON and signs them with Ed25519 keys.
- **Lineage tracking**: Links derived images (edits, crops, resizes, composites) to their registered parent records.
- **Verification**: Checks whether a file's SHA-256 matches a registered record, whether the record's hash and Ed25519 signature are intact, and whether any parent chain is valid.
- **CLI, REST API, and Web UI**: Usable as a standalone command-line tool, a FastAPI service backed by SQLite, or a single-server deployment serving both the API and the React web interface (including an Account page for password changes and session sign-out, and downloadable history bundles).
- **Operations & Security Tooling**: Built-in `doctor`, `keys list`, `keys rotate`, `audit`, `backup`, `restore-check`, and `prune` commands.

## What it is not

OriginTrace does not detect fake or AI-generated images. An exact match means a file is identical to a registered file, not that its content is true.

## Quick start

### Prerequisites

- Python 3.11 or newer
- Node.js 20 or newer (only needed to build or develop the web interface)

### 1. Set up the Python environment

On macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### 2. Run all checks

```bash
python scripts/check.py
```

### 3. Try the CLI

```bash
origintrace keygen
origintrace register path/to/image.png --by "Alice"
origintrace verify path/to/image.png path/to/image.png.origintrace.json
```

### 4. Run the web server locally

Build the frontend once:

```bash
cd frontend
npm install
npm run build
cd ..
```

Then start the combined server (API + web UI):

```bash
ORIGINTRACE_FRONTEND_DIR=frontend/dist ORIGINTRACE_AUTO_KEYGEN=true python -m origintrace.serve
```

See [docs/deployment.md](docs/deployment.md) for production configuration and Docker instructions.

### 5. Release readiness and final checks

```bash
python scripts/release_check.py
python scripts/final_check.py
```

## Architecture

- [10-minute walkthrough](docs/walkthrough.md)
- [Reviewer guide](docs/REVIEW_GUIDE.md)
- [Architecture overview](docs/architecture.md)
- [Record format](docs/record-format.md)
- [Threat model](docs/threat-model.md)
- [HTTP API reference](docs/api.md)
- [Deployment guide](docs/deployment.md)

## Limitations

- **Exact-byte matching**: Re-saving, re-compressing, stripping metadata, or cropping an image changes its SHA-256 hash. A modified file will report `no_match` unless it was explicitly registered as a new version.
- **No content truth claims**: A valid signature proves that a holder of the signing key registered that exact byte sequence at a given time; it does not verify that the scene depicted is real or unedited prior to registration.
- **Key custody**: If a signing private key is compromised, an attacker can sign new records under that key ID until the key is retired.
- **Single-node SQLite default**: The default configuration targets single-instance SQLite deployments.

## Contributing & Security

- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [https://github.com/Baibhab-Nayak/OriginTrace](https://github.com/Baibhab-Nayak/OriginTrace).
- To report a security vulnerability, please follow [SECURITY.md](SECURITY.md).
- Release history is tracked in [CHANGELOG.md](CHANGELOG.md).

## License

MIT License — see [LICENSE](LICENSE).
