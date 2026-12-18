import { Link } from "react-router-dom";
import type { ChainResult } from "../api/types";
import { formatTimestamp, shortHash } from "../lib/format";
import { relationshipLabel } from "../lib/relationships";
import { CopyButton } from "./CopyButton";
import { InlineMessage } from "./InlineMessage";
import { StatusPill } from "./StatusPill";
import styles from "./HistoryTimeline.module.css";

export interface HistoryTimelineProps {
  chain: ChainResult;
  currentRecordId?: string;
  linkTo?: (recordId: string) => string;
  showRegistrant?: boolean;
}

export function HistoryTimeline({
  chain,
  currentRecordId,
  linkTo,
  showRegistrant = true,
}: HistoryTimelineProps) {
  return (
    <div className={styles.wrap}>
      <ol className={styles.list}>
        {chain.links.map((link, idx) => {
          const isCurrent =
            Boolean(currentRecordId) && link.record_id === currentRecordId;
          const stepTitle = link.trusted
            ? `${link.position}. ${relationshipLabel(link.relationship)}`
            : `${link.position}. Unverified record`;

          const linkLabel =
            link.position === 1
              ? link.chain_link_valid
                ? "Valid original record"
                : "Not a valid original record"
              : link.chain_link_valid
                ? "Linked to previous version"
                : "Link to previous version broken";

          const staggerMs = Math.min(idx, 7) * 40;

          return (
            <li
              key={`${link.position}-${link.record_id ?? idx}`}
              className={
                isCurrent
                  ? `${styles.step} ${styles.stepCurrent}`
                  : styles.step
              }
              style={{ animationDelay: `${staggerMs}ms` }}
              aria-current={isCurrent ? "step" : undefined}
            >
              <span
                className={
                  link.trusted
                    ? styles.marker
                    : `${styles.marker} ${styles.markerUntrusted}`
                }
                aria-hidden="true"
              />

              <div className={styles.topRow}>
                <h3 className={styles.heading}>
                  {linkTo && link.record_id ? (
                    <Link to={linkTo(link.record_id)}>{stepTitle}</Link>
                  ) : (
                    stepTitle
                  )}
                </h3>
                {isCurrent && (
                  <StatusPill tone="info" label="This record" />
                )}
              </div>

              {link.trusted ? (
                <>
                  <div className={styles.meta}>
                    <span>
                      {link.registered_at
                        ? formatTimestamp(link.registered_at)
                        : "Unknown time"}
                    </span>
                    {showRegistrant && (
                      <span>
                        Registered by: {link.registered_by ?? "Not shown"}
                      </span>
                    )}
                  </div>
                  {link.file_sha256 && (
                    <div className={styles.hashRow}>
                      <code>{shortHash(link.file_sha256)}</code>
                      <CopyButton
                        value={link.file_sha256}
                        aria-label={`Copy fingerprint for step ${link.position}`}
                      />
                    </div>
                  )}
                </>
              ) : (
                <p className={styles.withheld}>
                  Details withheld: this record could not be verified.
                </p>
              )}

              <div className={styles.badges}>
                <StatusPill
                  tone={link.signature_valid ? "match" : "caution"}
                  label={
                    link.signature_valid
                      ? "Signature valid"
                      : "Signature not valid"
                  }
                />
                <StatusPill
                  tone={link.chain_link_valid ? "match" : "caution"}
                  label={linkLabel}
                />
              </div>
            </li>
          );
        })}
      </ol>

      {chain.messages.length > 0 && (
        <InlineMessage tone={chain.chain_valid ? "success" : "warning"}>
          <ul className={styles.msgList}>
            {chain.messages.map((msg, idx) => (
              <li key={`${idx}-${msg}`}>{msg}</li>
            ))}
          </ul>
        </InlineMessage>
      )}

      <p className={styles.note}>
        Version relationships are declared by whoever registered them.
        OriginTrace does not detect edits that were never registered.
      </p>
    </div>
  );
}
