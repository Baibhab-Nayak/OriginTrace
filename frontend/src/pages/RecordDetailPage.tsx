import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import type { ChainResult, Envelope } from "../api/types";
import { Button } from "../components/Button";
import { CodeValue } from "../components/CodeValue";
import { CopyButton } from "../components/CopyButton";
import { DefinitionList } from "../components/DefinitionList";
import { Disclosure } from "../components/Disclosure";
import { HistoryTimeline } from "../components/HistoryTimeline";
import { InlineMessage } from "../components/InlineMessage";
import { Skeleton } from "../components/Skeleton";
import {
  bundleFilename,
  downloadBlob,
  downloadJson,
  recordFilename,
} from "../lib/download";
import { describeApiError } from "../lib/errors";
import { formatBytes, formatTimestamp, shortHash } from "../lib/format";
import { describeOutcome, LIMITATIONS } from "../lib/outcomes";
import { relationshipLabel } from "../lib/relationships";
import styles from "./RecordDetailPage.module.css";

export function RecordDetailPage() {
  const { recordId = "" } = useParams();
  const [envelope, setEnvelope] = useState<Envelope | null>(null);
  const [history, setHistory] = useState<ChainResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | undefined>();
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    if (!recordId) return;
    let active = true;
    const controller = new AbortController();

    setLoading(true);
    setNotFound(false);
    setErrorMsg(undefined);

    Promise.all([
      endpoints.getRecord(recordId, { signal: controller.signal }),
      endpoints.getHistory(recordId, { signal: controller.signal }),
    ])
      .then(([env, hist]) => {
        if (!active) return;
        setEnvelope(env);
        setHistory(hist);
      })
      .catch((err) => {
        if (!active) return;
        if (err instanceof ApiError && err.status === 404) {
          setNotFound(true);
          return;
        }
        const described = describeApiError(err);
        if (described) setErrorMsg(described.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [recordId, reloadKey]);

  if (loading) {
    return (
      <div className={styles.page}>
        <h1>Record {shortHash(recordId)}</h1>
        <Skeleton height="12rem" />
        <Skeleton height="8rem" />
      </div>
    );
  }

  if (notFound) {
    return (
      <div className={styles.page}>
        <h1>Record not found.</h1>
        <p>
          This provenance record does not exist or belongs to another account.
        </p>
        <Link to="/records">Back to My records</Link>
      </div>
    );
  }

  if (errorMsg || !envelope || !history) {
    return (
      <div className={styles.page}>
        <h1>Record {shortHash(recordId)}</h1>
        <InlineMessage tone="error" role="alert">
          <p>{errorMsg ?? "Could not load this record."}</p>
          <Button
            variant="secondary"
            onClick={() => setReloadKey((k) => k + 1)}
          >
            Try again
          </Button>
        </InlineMessage>
      </div>
    );
  }

  const rec = envelope.record;
  const meta = rec.metadata;
  const exactOutcome = describeOutcome("exact_match");
  const prettyJson = JSON.stringify(envelope, null, 2);

  return (
    <div className={styles.page}>
      <section aria-labelledby="record-heading">
        <h1 id="record-heading">Record {shortHash(rec.record_id)}</h1>
        <div data-print-hide="true">
          <Button variant="ghost" onClick={() => window.print()}>
            Print this result
          </Button>
        </div>
      </section>

      <section className={styles.card} aria-label="Record details">
        <DefinitionList
          items={[
            {
              label: "Registered",
              value: formatTimestamp(rec.registered_at),
            },
            {
              label: "Registered by",
              value: rec.registered_by || "Not shown",
            },
            {
              label: "Relationship",
              value: relationshipLabel(rec.relationship),
            },
            {
              label: "File type",
              value: rec.mime_type,
            },
            {
              label: "File size",
              value: formatBytes(rec.file_size),
            },
            ...(meta && typeof meta.width === "number" && typeof meta.height === "number"
              ? [
                  {
                    label: "Dimensions",
                    value: `${meta.width} x ${meta.height} px`,
                  },
                ]
              : []),
            ...(meta?.format
              ? [{ label: "Image format", value: meta.format }]
              : []),
            {
              label: "Camera data present",
              value: meta?.has_exif ? "Yes" : "No",
            },
            {
              label: "Location data present",
              value: meta?.has_gps ? "Yes" : "No",
            },
            ...(rec.declared_note
              ? [
                  {
                    label: "Note",
                    value: (
                      <span className={styles.noteText}>
                        {rec.declared_note}
                      </span>
                    ),
                  },
                ]
              : []),
            {
              label: "Fingerprint",
              value: <CodeValue value={rec.file_sha256} />,
            },
            {
              label: "Record ID",
              value: <CodeValue value={rec.record_id} />,
            },
            {
              label: "Signing key ID",
              value: <CodeValue value={envelope.public_key_id} />,
            },
            ...(rec.parent_record_id
              ? [
                  {
                    label: "Previous version",
                    value: (
                      <Link to={`/records/${rec.parent_record_id}`}>
                        Previous version
                      </Link>
                    ),
                  },
                ]
              : []),
          ]}
        />

        <div className={styles.actions}>
          <Button
            variant="primary"
            onClick={() =>
              downloadJson(recordFilename(rec.record_id), envelope)
            }
          >
            Download record file
          </Button>
          <Button
            variant="secondary"
            onClick={() => {
              void endpoints
                .downloadHistoryBundle(rec.record_id)
                .then((blob) =>
                  downloadBlob(bundleFilename(rec.record_id), blob)
                );
            }}
          >
            Download history bundle
          </Button>
          <Button
            as="link"
            to={`/register?parent=${encodeURIComponent(rec.record_id)}`}
            variant="secondary"
          >
            Add a new version
          </Button>
        </div>
      </section>

      <section className={styles.card} aria-labelledby="history-heading">
        <h2 id="history-heading">Version history</h2>
        <HistoryTimeline
          chain={history}
          currentRecordId={rec.record_id}
          linkTo={(id) => `/records/${id}`}
          showRegistrant={true}
        />
      </section>

      <Disclosure label="Raw record">
        <div className={styles.rawWrap}>
          <div>
            <CopyButton value={prettyJson} label="Copy JSON" />
          </div>
          <div
            className={styles.rawScroll}
            tabIndex={0}
            aria-label="Raw record JSON"
          >
            <pre className={styles.rawPre}>{prettyJson}</pre>
          </div>
        </div>
      </Disclosure>

      <Disclosure label="What this record proves">
        <h3>What this proves</h3>
        <ul className={styles.list}>
          {exactOutcome.proves.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
        <h3>What this does not prove</h3>
        <ul className={styles.list}>
          {exactOutcome.doesNotProve.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </Disclosure>

      <div className={styles.limits}>
        <ul className={styles.list}>
          {LIMITATIONS.map((lim) => (
            <li key={lim}>{lim}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}
