# OriginTrace Version History

## What a Version Chain Is

A version chain is an ordered sequence of signed provenance records linking a derived image back to its registered original. The first record in the chain represents the original file (`original`), and each subsequent record declares how a newer file was produced from the record immediately before it using one of the supported relationships: `original`, `edit`, `crop`, `resize`, `composite`, `ai_edit`, or `other`.

---

## Rules a Valid Chain Must Follow

For a version chain to verify as intact (`chain_valid: true`), every link must satisfy all of the following rules:

1. **Original first**: Position 1 must have relationship `original` with `parent_record_id` and `parent_record_hash` both `null`.
2. **Derived versions afterwards**: Every later version must use a non-`original` relationship from the allowed set (`edit`, `crop`, `resize`, `composite`, `ai_edit`, `other`).
3. **Parent ID and parent hash**: Each version must name the immediately preceding record by both its `record_id` (`parent_record_id`) and the recomputed SHA-256 hash of its canonical JSON (`parent_record_hash`).
4. **Timestamps never go backwards**: Each child record's `registered_at` timestamp must be greater than or equal to its parent's `registered_at` timestamp.
5. **No repeated records**: A `record_id` may appear at most once in a chain (no cycles or duplicate entries).
6. **Maximum depth 100**: Chains are limited to at most 100 records (`MAX_CHAIN_DEPTH = 100`).
7. **Branches are allowed**: Multiple independent child versions (for example, a crop and a 90-degree rotation) may point to the same parent record as separate branches.

---

## How Tampering Is Detected

Suppose a user registers `V1` (original), `V2` (edit of `V1`), and `V3` (crop of `V2`):

- `V2` stores `parent_record_hash = sha256(canonical_json(V1))` inside `V2`'s signed `record`.
- If anyone alters `V1` in storage (for example, changing `registered_by` in `V1`'s `record_json`), `V1`'s own `record_hash` and Ed25519 signature fail immediately.
- Even if an attacker replaces `V1` with a newly forged record and re-signs `V1` with their own key, `V1`'s canonical hash changes, so `V2`'s stored `parent_record_hash` no longer matches `V1`—breaking the chain link at `V2` (and invalidating the chain ending at `V3`).

---

## What the History Proves

- Every record in the chain was signed by a key registered in the database.
- None of the signed records in the chain have been altered since they were created.
- Each version was explicitly linked by the signer to the exact canonical record before it, in non-decreasing timestamp order.

---

## What the History Does Not Prove

- **Relationships are declared by the registrant**: OriginTrace records what the signer claimed (`edit`, `crop`, etc.); it does not inspect pixels to verify that a crop or edit actually occurred.
- **OriginTrace does not detect edits that were never registered**: Any unregistered editing steps between versions are invisible.
- **Missing steps cannot be reconstructed**: If an intermediate parent record is deleted or missing, the chain fails verification.
- **Byte-identical files by the same user**: A file that is byte-identical to an earlier registered file by the same user cannot be registered again as a new version.
- **No truthfulness claim**: A valid version history says nothing about whether the image content is true or authentic.
- **Same-user chains only**: Chains only link records registered by the same user.

---

## Integrity Versus Provenance

File integrity and version-history provenance are evaluated separately:

- When you verify a file with history (`verify_file_with_history`), a file that is byte-identical to a validly signed `V3` record still reports an overall outcome of `exact_match`.
- If an earlier ancestor (such as `V1`) has been tampered with, the match's `result.chain_valid` is `false`, `match.history.chain_valid` is `false`, and the top-level messages explicitly warn that while the file matches the `V3` record, its documented version history failed verification and should not be relied upon.

---

## Checking a chain without OriginTrace

You can verify a version chain with the CLI:

```bash
origintrace chain original.origintrace.json edit.origintrace.json --public-key keys/signing_key.pub.pem --image edit.png
```

You can also verify the same chain independently using the standalone script:

```bash
python docs/examples/verify_chain_independent.py --key keys/signing_key.pub.pem --image edit.png original.origintrace.json edit.origintrace.json
```

The two programs share no code.

