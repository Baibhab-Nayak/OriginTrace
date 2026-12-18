import { CodeValue } from "../components/CodeValue";
import { CopyButton } from "../components/CopyButton";
import { StatusPill } from "../components/StatusPill";
import { describeOutcome, LIMITATIONS, type Outcome } from "../lib/outcomes";
import styles from "./HowItWorksPage.module.css";

const OUTCOMES: Outcome[] = [
  "exact_match",
  "no_match",
  "insufficient_provenance",
];

const INDEPENDENT_FILE_CMD =
  "python docs/examples/verify_independent.py IMAGE RECORD KEY.pub.pem";
const CLI_VERIFY_CMD =
  "python -m origintrace verify IMAGE RECORD --public-key KEY.pub.pem";
const INDEPENDENT_CHAIN_CMD =
  "python docs/examples/verify_chain_independent.py --key KEY.pub.pem RECORD1 RECORD2";

export function HowItWorksPage() {
  return (
    <div className={styles.page}>
      <h1 className={styles.title}>How OriginTrace works</h1>
      <p className={styles.lead}>
        OriginTrace records cryptographic fingerprints and Ed25519 signatures so
        anyone can check whether a file is identical to a registered version.
      </p>

      <section className={styles.section}>
        <h2>The short version</h2>
        <ol className={styles.steps}>
          <li>
            <strong>Fingerprint:</strong> OriginTrace computes a SHA-256 hash of
            the exact file bytes.
          </li>
          <li>
            <strong>Record:</strong> Technical metadata and the registrant label
            are serialized into deterministic canonical JSON.
          </li>
          <li>
            <strong>Signature:</strong> The server signs the canonical record
            with its Ed25519 private key.
          </li>
          <li>
            <strong>Store:</strong> Only the hash, metadata summary, and signed
            record are stored, never the image itself.
          </li>
          <li>
            <strong>Verify:</strong> Later, anyone can hash a file and verify it
            against the stored record or a downloaded record file.
          </li>
        </ol>
      </section>

      <section className={styles.section}>
        <h2>What a match means</h2>
        <div className={styles.outcomes}>
          {OUTCOMES.map((outcome) => {
            const info = describeOutcome(outcome);
            return (
              <div key={outcome} className={styles.outcomeCard}>
                <div className={styles.outcomeHeader}>
                  <StatusPill tone={info.tone} label={info.label} />
                </div>
                <p className={styles.outcomeSummary}>{info.summary}</p>
                <ul className={styles.list}>
                  {info.doesNotProve.map((line) => (
                    <li key={line}>{line}</li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      </section>

      <section className={styles.section}>
        <h2>What OriginTrace cannot tell you</h2>
        <ul className={styles.list}>
          <li>
            It does not detect fake or AI-generated images.
          </li>
          <li>
            The registered-by name is a self-declared label, not an identity
            check.
          </li>
          <li>
            Edits that were never registered are not detected.
          </li>
          <li>
            Re-saved, re-compressed, or cropped copies have a different SHA-256
            fingerprint and will not match the original record.
          </li>
          <li>
            A record is evidence about a file&apos;s fingerprint at registration
            time, not about the truth of its content.
          </li>
        </ul>
      </section>

      <section className={styles.section}>
        <h2>Your files and privacy</h2>
        <ul className={styles.list}>
          <li>Uploaded image files are not stored on the server.</li>
          <li>
            Fingerprint-only checking is available on the Verify page so your
            image never leaves your browser.
          </li>
          <li>
            GPS coordinates and binary camera blobs are stripped and never
            stored.
          </li>
        </ul>
      </section>

      <section className={styles.section}>
        <h2>Check it yourself</h2>
        <p className={styles.copy}>
          You can download a public key from the Public keys page and verify a
          record locally without trusting this website:
        </p>
        <div className={styles.commandList}>
          <div className={styles.commandRow}>
            <CodeValue value={INDEPENDENT_FILE_CMD} />
            <CopyButton value={INDEPENDENT_FILE_CMD} label="Copy command" />
          </div>
          <div className={styles.commandRow}>
            <CodeValue value={CLI_VERIFY_CMD} />
            <CopyButton value={CLI_VERIFY_CMD} label="Copy command" />
          </div>
          <div className={styles.commandRow}>
            <CodeValue value={INDEPENDENT_CHAIN_CMD} />
            <CopyButton value={INDEPENDENT_CHAIN_CMD} label="Copy command" />
          </div>
        </div>
      </section>

      <section className={styles.limitations}>
        <h2>Key limitations</h2>
        <ul className={styles.list}>
          {LIMITATIONS.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}
