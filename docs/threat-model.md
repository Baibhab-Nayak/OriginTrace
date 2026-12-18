# OriginTrace Threat Model

## Threat Matrix

| Threat | What OriginTrace Does | What It Cannot Do |
| --- | --- | --- |
| File altered after registration | Computes SHA-256 of the candidate file; any single-byte change fails to match and returns `no_match`. | Cannot tell whether a changed file was maliciously edited or simply re-saved. |
| Record altered in the database | Recomputes `record_hash` and verifies the Ed25519 signature over canonical JSON, returning `insufficient_provenance`. | Cannot automatically recover the original unaltered record. |
| Version history rewritten | Recomputes each ancestor's canonical hash and checks `parent_record_hash`, `parent_record_id`, and non-decreasing timestamps. | Cannot detect edits that were never registered. |
| Attacker re-signs a record with their own key | Checks `public_key_id` against `signing_keys` and verifies key integrity; child `parent_record_hash` also breaks if an ancestor is replaced. | Cannot stop someone from running a separate server with their own keys. |
| Someone registers a stolen photo first | Records who registered it (`registered_by`) and when (`registered_at`). | Cannot prove the first registrant was the original creator. |
| Edited file uploaded without registering steps | Reports `no_match` for the modified bytes because no record matches that hash. | OriginTrace does not detect edits that were never registered. |
| Re-saved or compressed file | Treats any byte difference as `no_match` (exact cryptographic SHA-256 matching only). | Cannot match perceptually similar or re-encoded images. |
| AI-generated image registered as original | Records the file's SHA-256, registrant label, and timestamp. | Does not detect AI-generated content and does not confirm truthfulness. |
| Server signing key stolen | Supports key rotation (`rotate_signing_key`) to mark the old key `retired` and block future signing with it. | Cannot prevent an attacker who possesses the stolen private key from forging signatures for that key. |
| Someone with database access deleting records | Prevents forging valid signed records without the private key. | A database owner can delete rows from `records` or `verification_logs`. |
| False identity at signup | Validates `registered_by` length and characters (`clean_label`) and associates records with an authenticated user account. | `registered_by` is a free-text label; OriginTrace performs no identity or email verification. |
| Decompression bombs and oversized uploads | Rejects oversized requests in `BodySizeLimitMiddleware` (`413`) and catches Pillow decompression-bomb errors/warnings (`415`). | Does not prevent authenticated users from uploading many valid small images up to their rate limit. |
| Brute-force login | Hashes passwords with scrypt, uses `dummy_verify` for unknown emails, and throttles by IP (`login_ip`) and email (`login_email_failures`). | Cannot persist rate-limit state across server restarts or multiple worker processes. |
| Spoofed forwarded-IP headers | Ignores `X-Forwarded-For` by default (`ORIGINTRACE_TRUST_FORWARDED_FOR=false`). | Relies on a trusted reverse proxy overwriting `X-Forwarded-For` when enabled. |
| XSS and token theft | Sets `nosniff`, `DENY`, `no-referrer`, `no-store` on `/auth/*`, stores only SHA-256 token hashes in DB, and keeps JSON responses inert. | Cannot protect bearer tokens if a client-side XSS vulnerability is introduced in a frontend. |

---

## Operational Assumptions

- **HTTPS is required in any real deployment** so passwords, bearer tokens, and uploaded images are encrypted in transit.
- **Rate limits are in-memory and per process**: counters reset on restart and are not shared across multiple worker processes.
- **SQLite is intended for single-server use**; multi-node deployments require a shared database backend.
- **The signing key must be protected, backed up, and never committed** to version control (`.gitignore` excludes `*.pem`, `*.key`, `keys/`, and `.devdata/`).

---

## Known Limitations

- **Relationships are declared, not detected**: OriginTrace records the `relationship` claimed by the registrant and does not inspect pixels to verify edits.
- **Identical bytes cannot be registered twice by the same user**: enforced by the unique `(user_id, file_sha256)` constraint.
- **Chains link records by the same user**: a user cannot extend another user's record into a version chain.
- **No identity verification**: `registered_by` and account emails are not verified by a certificate authority or email confirmation flow.
- **Database deletion**: a database administrator can delete records, though they cannot forge valid signed records without the private key.
- **Stolen session token**: if a bearer token is stolen, the attacker can act as that user until expiry. **Mitigations**: `POST /auth/logout-all` revokes every active session, and `POST /auth/password` revokes all other sessions. **Limitation**: OriginTrace V1 has no email-based password recovery.
- **Shared history bundles**: exported `.chain.zip` bundles contain only signed provenance records and public keys (`keys/*.pub.pem`), never images or private keys.

