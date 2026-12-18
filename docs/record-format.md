# OriginTrace Provenance Record Format (V1)

## Purpose

OriginTrace provides a simple, verifiable record binding an image file's cryptographic fingerprint (SHA-256) to a registration claim signed with an Ed25519 private key.

In media provenance, three distinct concepts are often confused:

- **Integrity**: Proof that a file's bytes have not changed since a record was created.
- **Provenance**: A signed, verifiable history of who registered a file, when it was registered, and any declared relationship to an earlier record.
- **Authenticity (Truthfulness)**: Whether the scene depicted in an image actually happened or was not AI-generated or staged.

**OriginTrace V1 supports Integrity and Provenance only.** It does not detect AI-generated or manipulated content, and a valid signature does not confirm that an image's content is truthful.

---

## The Envelope

A saved `.origintrace.json` file is a JSON object called an **envelope**. It wraps the signed `record` together with its hash, signature, and signing key identifier.

### Envelope Keys

| Key | Type | Meaning | Example |
| --- | --- | --- | --- |
| `record` | `object` | The provenance payload covered by the signature and `record_hash`. | `{ "schema_version": 1, ... }` |
| `record_hash` | `string` | Lowercase 64-char hex SHA-256 of the canonical JSON bytes of `record`. | `"a3b1...9f02"` |
| `signature` | `string` | Base64-encoded (padded ASCII) Ed25519 signature over the canonical JSON bytes of `record`. | `"mQENBF..."` |
| `public_key_id` | `string` | First 16 lowercase hex chars of SHA-256 of the signer's raw Ed25519 public key bytes. | `"4f8c1e2a90b7d311"` |

### Record Keys

Every `record` object in `schema_version` `1` contains exactly these 12 keys:

| Key | Type | Meaning | Example |
| --- | --- | --- | --- |
| `schema_version` | `integer` | Format version number. Always `1` for V1 records. | `1` |
| `record_id` | `string` | Unique identifier for this record (UUIDv4 by default). | `"550e8400-e29b-41d4-a716-446655440000"` |
| `file_sha256` | `string` | Lowercase 64-char hex SHA-256 digest of the registered image file bytes. | `"e3b0c442..."` |
| `file_size` | `integer` | Exact byte length of the registered image file on disk. | `245760` |
| `mime_type` | `string` | Content-detected MIME type (`image/jpeg`, `image/png`, or `image/webp`). | `"image/png"` |
| `registered_at` | `string` | UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ` (no microseconds). | `"2026-12-15T10:30:00Z"` |
| `registered_by` | `string` | Non-empty string (max 200 chars) identifying who registered the file. | `"alice"` |
| `metadata` | `object` | Safe image metadata (`format`, `mime_type`, `width`, `height`, `mode`, `file_size`, `has_exif`, `has_gps`, `exif`). GPS coordinates are never included. | `{ "format": "PNG", ... }` |
| `relationship` | `string` | Declared relationship: one of `original`, `edit`, `crop`, `resize`, `composite`, `ai_edit`, or `other`. | `"original"` |
| `parent_record_id` | `string \| null` | `record_id` of the parent record if `relationship` is not `original`, else `null`. | `null` |
| `parent_record_hash` | `string \| null` | `record_hash` of the parent envelope if `relationship` is not `original`, else `null`. | `null` |
| `declared_note` | `string \| null` | Optional human-readable note (max 500 chars), or `null`. | `"Camera original"` |

---

## Worked Example Envelope

> Note: `file_sha256`, `record_hash`, `signature`, and `public_key_id` below are **illustrative placeholder values**, not a real cryptographic signature.

```json
{
  "record": {
    "schema_version": 1,
    "record_id": "550e8400-e29b-41d4-a716-446655440000",
    "file_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "file_size": 102400,
    "mime_type": "image/png",
    "registered_at": "2026-12-15T10:30:00Z",
    "registered_by": "demo-user",
    "metadata": {
      "format": "PNG",
      "mime_type": "image/png",
      "width": 800,
      "height": 600,
      "mode": "RGB",
      "file_size": 102400,
      "has_exif": false,
      "has_gps": false,
      "exif": {}
    },
    "relationship": "original",
    "parent_record_id": null,
    "parent_record_hash": null,
    "declared_note": "Illustrative example"
  },
  "record_hash": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
  "public_key_id": "0123456789abcdef"
}
```

---

## Canonical JSON Rules

To ensure the same `record` always hashes and verifies identically regardless of dictionary key order, `record` is serialized to canonical JSON bytes before hashing or signing:

1. Keys are sorted lexicographically at every nesting level (`sort_keys=True`).
2. No whitespace is emitted outside string values (`separators=(",", ":")`).
3. Non-ASCII characters are written as raw UTF-8 rather than `\uXXXX` escapes (`ensure_ascii=False`).
4. `NaN` and infinity floats are forbidden (`allow_nan=False`).
5. Python tuples are serialized as JSON arrays (lists).
6. The final string is encoded as UTF-8 bytes.

**Float Limitation:** Floats are formatted using Python's `repr` rules, so `1.0` stays `1.0` and is **not** equal to integer `1`. This is a simple deterministic format, not a full implementation of RFC 8785; cross-language records should avoid floating-point values where possible.

---

## How a Record Is Created and Signed

1. Inspect the image file using Pillow to validate its format (`JPEG`, `PNG`, or `WEBP`), dimensions, and safe EXIF metadata (stripping all GPS values).
2. Compute the lowercase hex SHA-256 digest of the file's raw bytes.
3. Assemble the 12-field `record` dictionary with `schema_version` set to `1`.
4. Serialize `record` to canonical UTF-8 JSON bytes.
5. Compute `record_hash` as the lowercase hex SHA-256 of those canonical bytes.
6. Sign those same canonical bytes with the Ed25519 private key and encode the 64-byte signature as padded ASCII base64.
7. Compute `public_key_id` as the first 16 lowercase hex characters of the SHA-256 of the raw 32-byte Ed25519 public key.
8. Package `record`, `record_hash`, `signature`, and `public_key_id` into the envelope.

---

## How Verification Works

1. Check that the envelope is a JSON object with exactly `record`, `record_hash`, `signature`, and `public_key_id`, and that `record` has `schema_version` `1`, a string `record_id`, and a 64-character lowercase hex `file_sha256`.
2. Re-serialize `record` to canonical UTF-8 JSON bytes and compute its SHA-256; verify it equals `record_hash`.
3. Compute the `public_key_id` of the provided Ed25519 public key and verify it equals the envelope's `public_key_id`.
4. Decode `signature` from base64 (must be 64 bytes) and verify it with the Ed25519 public key over the canonical bytes.
5. Compute the SHA-256 of the candidate image file and compare it to `record["file_sha256"]`.

### Outcomes

- `exact_match`: `record_hash`, `public_key_id`, and `signature` are all valid, and the image file's SHA-256 matches `record["file_sha256"]`. Meaning: the file is byte-for-byte identical to the registered file. What it does **not** mean: it does not confirm that the image content is truthful, unedited before registration, or real.
- `no_match`: `record_hash`, `public_key_id`, and `signature` are all valid, but the image file's SHA-256 does not match `record["file_sha256"]`. Meaning: the provenance record itself is intact and validly signed, but this file is not the registered file. What it does **not** mean: it does not mean the file is fake; it may simply be a different file or a re-saved copy.
- `insufficient_provenance`: The envelope is malformed, `record_hash` fails, `public_key_id` does not match, or the Ed25519 `signature` is invalid. Meaning: there is not enough trustworthy evidence to rely on this record. What it does **not** mean: it cannot distinguish between tampering and a mismatched public key on its own.

---

## Independent Verification

You can verify any OriginTrace record without installing `origintrace` by running the standalone script in [verify_independent.py](examples/verify_independent.py) (requires only Python's standard library and `cryptography`):

```bash
python docs/examples/verify_independent.py path/to/image.png path/to/image.png.origintrace.json path/to/signing_key.pub.pem
```

---

## What a Record Proves—and What It Does Not Prove

- **Key trust**: A valid signature only proves the record was signed by whoever holds the matching private key. You must verify out-of-band that the public key belongs to the expected person or organization.
- **Declared, not detected, edits**: Fields such as `relationship` and `declared_note` are self-reported by the signer; OriginTrace does not automatically detect whether an image was cropped, composited, or AI-edited.
- **No identity proof beyond `registered_by`**: The `registered_by` string is whatever label the signer chose; it is not verified by a certificate authority.
- **No truthfulness claim**: Signing an image does not make its visual content true or authentic.
- **Re-saved or compressed files will not match**: Even a lossless re-encode or a single metadata byte change alters the SHA-256 and produces `no_match`.

---

## Versioning

`schema_version` is `1` for this format. Any change to the set of signed fields in `record`, their types, or the canonicalization rules requires incrementing `schema_version` so verifiers never silently misinterpret older or newer records.
