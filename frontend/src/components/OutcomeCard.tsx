import type { ReactNode, RefObject } from "react";
import { describeOutcome, type Outcome } from "../lib/outcomes";
import { CodeValue } from "./CodeValue";
import { Disclosure } from "./Disclosure";
import { StatusPill } from "./StatusPill";
import styles from "./OutcomeCard.module.css";

export interface OutcomeCardProps {
  outcome: Outcome;
  fingerprint: string;
  messages: string[];
  limitations: string[];
  headlineRef?: RefObject<HTMLHeadingElement | null>;
  children?: ReactNode;
}

export function OutcomeCard({
  outcome,
  fingerprint,
  messages,
  limitations,
  headlineRef,
  children,
}: OutcomeCardProps) {
  const desc = describeOutcome(outcome);

  return (
    <section className={styles.card} aria-label={desc.label}>
      <div className={styles.header}>
        <StatusPill tone={desc.tone} label={desc.label} />
        <h2 ref={headlineRef} tabIndex={-1} className={styles.headline}>
          {desc.headline}
        </h2>
        <p className={styles.summary}>{desc.summary}</p>
      </div>

      <CodeValue label="File fingerprint (SHA-256)" value={fingerprint} />

      {messages.length > 0 && (
        <ul className={styles.list}>
          {messages.map((msg, idx) => (
            <li key={`${idx}-${msg}`}>{msg}</li>
          ))}
        </ul>
      )}

      {children}

      <Disclosure label="What this result does and does not prove">
        <h3 className={styles.subHeading}>What this proves</h3>
        <ul className={styles.list}>
          {desc.proves.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
        <h3 className={styles.subHeading}>What this does not prove</h3>
        <ul className={styles.list}>
          {desc.doesNotProve.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </Disclosure>

      <div className={styles.limits}>
        <h3 className={styles.limitsTitle}>Limits of this check</h3>
        <ul className={styles.list}>
          {limitations.map((lim) => (
            <li key={lim}>{lim}</li>
          ))}
        </ul>
      </div>
    </section>
  );
}
