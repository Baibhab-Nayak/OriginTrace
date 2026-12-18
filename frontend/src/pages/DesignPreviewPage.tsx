import { useState } from "react";
import type { ChainResult } from "../api/types";
import { Button } from "../components/Button";
import { CodeValue } from "../components/CodeValue";
import { CopyButton } from "../components/CopyButton";
import { DefinitionList } from "../components/DefinitionList";
import { Disclosure } from "../components/Disclosure";
import { FileDropzone } from "../components/FileDropzone";
import { HistoryTimeline } from "../components/HistoryTimeline";
import { InlineMessage } from "../components/InlineMessage";
import { OutcomeCard } from "../components/OutcomeCard";
import { Pagination } from "../components/Pagination";
import { ProgressBar } from "../components/ProgressBar";
import { RadioGroup } from "../components/RadioGroup";
import { Select } from "../components/Select";
import { Skeleton } from "../components/Skeleton";
import { Spinner } from "../components/Spinner";
import { StatusPill } from "../components/StatusPill";
import { TextArea } from "../components/TextArea";
import { TextField } from "../components/TextField";
import { ThemeToggle } from "../components/ThemeToggle";
import { LIMITATIONS, type Outcome } from "../lib/outcomes";
import tokensCss from "../styles/tokens.css?raw";
import styles from "./DesignPreviewPage.module.css";

function extractTokenHex(tokenName: string): string {
  const escaped = tokenName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const matches = Array.from(
    tokensCss.matchAll(new RegExp(`${escaped}:\\s*([^;]+);`, "g"))
  ).map((m) => m[1]?.trim() ?? "");
  const unique = Array.from(new Set(matches.filter(Boolean)));
  return unique.join(" / ");
}

const TOKEN_NAMES = [
  "--bg",
  "--surface",
  "--surface-sunken",
  "--border",
  "--text",
  "--text-muted",
  "--accent",
  "--match-fg",
  "--neutral-fg",
  "--caution-fg",
  "--danger-fg",
];

const COLOR_TOKENS = TOKEN_NAMES.map((name) => ({
  name,
  hex: extractTokenHex(name),
}));

const OUTCOMES: Outcome[] = [
  "exact_match",
  "no_match",
  "insufficient_provenance",
];

const SAMPLE_HASH =
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const VALID_CHAIN: ChainResult = {
  chain_valid: true,
  length: 3,
  root_record_id: "00000000-0000-4000-8000-000000000001",
  head_record_id: "00000000-0000-4000-8000-000000000003",
  links: [
    {
      position: 1,
      record_id: "00000000-0000-4000-8000-000000000001",
      relationship: "original",
      registered_at: "2026-12-14T10:00:00Z",
      registered_by: "alice",
      file_sha256: SAMPLE_HASH,
      record_hash_valid: true,
      signature_valid: true,
      chain_link_valid: true,
      trusted: true,
    },
    {
      position: 2,
      record_id: "00000000-0000-4000-8000-000000000002",
      relationship: "edit",
      registered_at: "2026-12-14T10:15:00Z",
      registered_by: "bob",
      file_sha256: SAMPLE_HASH,
      record_hash_valid: true,
      signature_valid: true,
      chain_link_valid: true,
      trusted: true,
    },
    {
      position: 3,
      record_id: "00000000-0000-4000-8000-000000000003",
      relationship: "crop",
      registered_at: "2026-12-14T10:30:00Z",
      registered_by: "carol",
      file_sha256: SAMPLE_HASH,
      record_hash_valid: true,
      signature_valid: true,
      chain_link_valid: true,
      trusted: true,
    },
  ],
  messages: ["The recorded version history is intact."],
};

const BROKEN_CHAIN: ChainResult = {
  chain_valid: false,
  length: 3,
  root_record_id: "00000000-0000-4000-8000-000000000001",
  head_record_id: "00000000-0000-4000-8000-000000000003",
  links: [
    VALID_CHAIN.links[0]!,
    {
      position: 2,
      record_id: "00000000-0000-4000-8000-000000000002",
      relationship: null,
      registered_at: null,
      registered_by: null,
      file_sha256: null,
      record_hash_valid: false,
      signature_valid: false,
      chain_link_valid: false,
      trusted: false,
    },
    VALID_CHAIN.links[2]!,
  ],
  messages: ["The recorded version history cannot be trusted."],
};

const SINGLE_CHAIN: ChainResult = {
  chain_valid: true,
  length: 1,
  root_record_id: "00000000-0000-4000-8000-000000000001",
  head_record_id: "00000000-0000-4000-8000-000000000001",
  links: [VALID_CHAIN.links[0]!],
  messages: ["The recorded version history is intact."],
};

export function DesignPreviewPage() {
  const [radioVal, setRadioVal] = useState("a");
  const [noteVal, setNoteVal] = useState("a".repeat(485));
  const [selectVal, setSelectVal] = useState("edit");
  const [dropFile, setDropFile] = useState<File | null>(null);
  const sampleFile = new File(["demo"], "sample.png", { type: "image/png" });

  return (
    <div className={styles.page}>
      <section aria-labelledby="design-heading">
        <h1 id="design-heading">Design preview</h1>
        <p>Component states, color tokens, and verification outcome cards.</p>
      </section>

      <section className={styles.section} aria-labelledby="buttons-heading">
        <h2 id="buttons-heading">Buttons</h2>
        <div className={styles.row}>
          <Button variant="primary">Primary</Button>
          <Button variant="secondary">Secondary</Button>
          <Button variant="ghost">Ghost</Button>
          <Button variant="danger">Danger</Button>
          <Button size="lg">Large</Button>
          <Button loading>Loading</Button>
          <Button disabled>Disabled</Button>
        </div>
      </section>

      <section className={styles.section} aria-labelledby="fields-heading">
        <h2 id="fields-heading">Inputs, radio, select, and progress</h2>
        <div className={styles.stack}>
          <TextField label="Standard field" placeholder="alice" />
          <TextField
            label="With hint"
            hint="10 to 128 characters."
            defaultValue="sample"
          />
          <TextField
            label="With error"
            error="This field is required."
            required
          />
          <TextField
            label="Password field"
            type="password"
            defaultValue="secret-value"
          />
          <TextArea
            label="Note near limit"
            maxCount={500}
            value={noteVal}
            onChange={(e) => setNoteVal(e.target.value)}
          />
          <Select
            label="Relationship"
            value={selectVal}
            onChange={(e) => setSelectVal(e.target.value)}
            options={[
              { value: "edit", label: "Edited" },
              { value: "crop", label: "Cropped" },
            ]}
          />
          <RadioGroup
            legend="Sample radio group"
            value={radioVal}
            onChange={setRadioVal}
            options={[
              { value: "a", label: "Option A", description: "First choice" },
              { value: "b", label: "Option B", description: "Second choice" },
            ]}
          />
          <ProgressBar label="Determinate 60%" value={60} />
          <ProgressBar label="Indeterminate" value={null} />
        </div>
      </section>

      <section className={styles.section} aria-labelledby="dropzone-heading">
        <h2 id="dropzone-heading">FileDropzone states</h2>
        <div className={styles.stack}>
          <FileDropzone
            label="Empty dropzone"
            file={dropFile}
            onFile={setDropFile}
          />
          <FileDropzone
            label="With selected file"
            file={sampleFile}
            onFile={() => undefined}
          />
          <FileDropzone
            label="With error"
            file={null}
            onFile={() => undefined}
            error="This file is not supported."
          />
          <FileDropzone
            label="Disabled"
            file={null}
            onFile={() => undefined}
            disabled
          />
        </div>
      </section>

      <section className={styles.section} aria-labelledby="pills-heading">
        <h2 id="pills-heading">Status pills, definitions, pagination</h2>
        <div className={styles.row}>
          <StatusPill tone="match" label="Exact match found" />
          <StatusPill tone="neutral" label="No exact match" />
          <StatusPill tone="caution" label="Insufficient provenance" />
          <StatusPill tone="danger" label="Error" />
          <StatusPill tone="info" label="Info" />
          <Spinner />
          <CopyButton value={SAMPLE_HASH} />
          <ThemeToggle />
        </div>
        <div className={styles.stack}>
          <Skeleton width="60%" />
          <CodeValue label="SHA-256 fingerprint" value={SAMPLE_HASH} />
          <DefinitionList
            items={[
              { label: "Registered by", value: "alice" },
              { label: "Format", value: "PNG" },
            ]}
          />
          <Pagination
            currentPage={2}
            totalPages={5}
            hrefForPage={(p) => `/records?page=${p}`}
          />
        </div>
      </section>

      <section className={styles.section} aria-labelledby="messages-heading">
        <h2 id="messages-heading">Inline messages and disclosure</h2>
        <div className={styles.stack}>
          <InlineMessage tone="info">Informational notice.</InlineMessage>
          <InlineMessage tone="success">Verification succeeded.</InlineMessage>
          <InlineMessage tone="warning">Warning message.</InlineMessage>
          <InlineMessage tone="error">Error message.</InlineMessage>
          <Disclosure label="Technical details">
            <p>Canonical JSON bytes are signed using Ed25519.</p>
          </Disclosure>
        </div>
      </section>

      <section className={styles.section} aria-labelledby="tokens-heading">
        <h2 id="tokens-heading">Color tokens</h2>
        <table className={styles.table}>
          <thead>
            <tr>
              <th>Swatch</th>
              <th>Token</th>
              <th>Light / Dark hex</th>
            </tr>
          </thead>
          <tbody>
            {COLOR_TOKENS.map((tok) => (
              <tr key={tok.name}>
                <td>
                  <span
                    className={styles.swatch}
                    style={{ backgroundColor: `var(${tok.name})` }}
                    aria-hidden="true"
                  />
                </td>
                <td>
                  <code>{tok.name}</code>
                </td>
                <td>
                  <code>{tok.hex}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className={styles.section} aria-labelledby="outcomes-heading">
        <h2 id="outcomes-heading">Outcome cards</h2>
        <div className={styles.outcomes}>
          {OUTCOMES.map((outcome) => (
            <OutcomeCard
              key={outcome}
              outcome={outcome}
              fingerprint={SAMPLE_HASH}
              messages={["Sample verification message."]}
              limitations={LIMITATIONS}
            />
          ))}
        </div>
      </section>

      <section className={styles.section} aria-labelledby="timelines-heading">
        <h2 id="timelines-heading">History timelines</h2>
        <h3>Valid 3-step chain</h3>
        <HistoryTimeline
          chain={VALID_CHAIN}
          currentRecordId={VALID_CHAIN.links[2]!.record_id!}
        />
        <h3>Broken middle link</h3>
        <HistoryTimeline chain={BROKEN_CHAIN} />
        <h3>Single original</h3>
        <HistoryTimeline chain={SINGLE_CHAIN} />
      </section>

      <section className={styles.section} aria-labelledby="polish-heading">
        <h2 id="polish-heading">Offline and error states</h2>
        <InlineMessage tone="warning" role="status">
          You are offline. Checks will not work until you reconnect.
        </InlineMessage>
        <div role="alert" className={styles.card}>
          <h3>This page could not be displayed</h3>
          <Button variant="primary">Reload page</Button>
        </div>
      </section>
    </div>
  );
}
