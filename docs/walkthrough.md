# OriginTrace 10-Minute Walkthrough

This guided tour walks through OriginTrace end to end on your own machine using both the web interface and the command line.

## 1. Set up the environment

Create a Python 3.11+ virtual environment and install OriginTrace with development tools:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Install the frontend dependencies:

```bash
cd frontend
npm install
cd ..
```

## 2. Start the dev server and web interface

In one terminal, start the local API server (it initializes `.devdata/` with a SQLite database and a local Ed25519 key):

```bash
python scripts/dev_server.py
```

In a second terminal, start the Vite frontend dev server:

```bash
cd frontend
npm run dev
```

Open the local URL printed by Vite in your browser.

## 3. Register, verify, and test a 1-byte change in the browser

1. **Sign up and log in**: Create a local account on the **Sign up** page.
2. **Register an image**: Open **Register**, drop a JPEG, PNG, or WebP image, enter a registrant label, and submit.
3. **Download the record**: On the record detail page, download the `.origintrace.json` provenance envelope.
4. **Verify by fingerprint only**: Open **Verify**, switch to fingerprint-only mode, and select the same image. Your browser hashes the file locally without uploading it and reports **Exact match found**.
5. **Change one byte**: Make a copy of the image, append one byte to the copy, and verify it. Because the SHA-256 fingerprint changed, OriginTrace reports **No exact match**.
6. **Add a derived version**: From the original record detail page, register an edited version (for example, `edit` or `crop`) and inspect the resulting version timeline.

## 4. Try the command-line workflow

Generate a key pair, register an original image, and verify it:

```bash
python -m origintrace keygen
python -m origintrace register path/to/original.png --by "Alice"
python -m origintrace verify path/to/original.png path/to/original.png.origintrace.json
```

Register a derived version and verify the full version chain:

```bash
python -m origintrace register path/to/edited.png --by "Alice" --parent path/to/original.png.origintrace.json --relationship edit
python -m origintrace chain path/to/original.png.origintrace.json path/to/edited.png.origintrace.json --image path/to/edited.png
```

## 5. Verify independently without OriginTrace

You can check a single record or a chain using standalone scripts that import nothing from `origintrace`:

```bash
python docs/examples/verify_independent.py path/to/original.png path/to/original.png.origintrace.json keys/signing_key.pub.pem
python docs/examples/verify_chain_independent.py --key keys/signing_key.pub.pem --image path/to/edited.png path/to/original.png.origintrace.json path/to/edited.png.origintrace.json
```

## 6. Run audit, backup, and restore-check

Inspect the database read-only, create an online SQLite backup, and verify the backup non-destructively:

```bash
python -m origintrace audit
python -m origintrace backup --out backups/tour-backup
python -m origintrace restore-check backups/tour-backup
```

## What you have not proven

- OriginTrace **does not detect** fake, staged, or AI-generated images.
- An exact match means a file is byte-identical to a registered file, not that its content is true.
- Registered-by labels are self-declared text, not verified real-world identities.
- Version relationships are declared by whoever registered them; unregistered edits are not detected.
- This is a pre-release prototype, **not for evidentiary** or legal use without independent operational controls.
