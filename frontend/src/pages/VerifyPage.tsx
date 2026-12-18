import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import type { RecordCheckResponse, VerifyResponse } from "../api/types";
import { Button } from "../components/Button";
import { CodeValue } from "../components/CodeValue";
import { DefinitionList } from "../components/DefinitionList";
import { FileDropzone } from "../components/FileDropzone";
import { HistoryTimeline } from "../components/HistoryTimeline";
import { InlineMessage } from "../components/InlineMessage";
import { OutcomeCard } from "../components/OutcomeCard";
import { ProgressBar } from "../components/ProgressBar";
import { RadioGroup, type RadioOption } from "../components/RadioGroup";
import { Spinner } from "../components/Spinner";
import { describeApiError } from "../lib/errors";
import { MAX_RECORD_FILE_BYTES } from "../lib/files";
import { formatTimestamp } from "../lib/format";
import { sha256Hex } from "../lib/hash";
import styles from "./VerifyPage.module.css";

type VerifyMode = "private" | "upload" | "record";
type PagePhase = "idle" | "hashing" | "checking" | "result" | "error";

const MODE_OPTIONS: readonly RadioOption<VerifyMode>[] = [
  {
    value: "private",
    label: "Fingerprint on this device",
    description:
      "The file is fingerprinted in your browser. Only the fingerprint is sent to the server; the file never leaves your device.",
  },
  {
    value: "upload",
    label: "Upload the file",
    description:
      "The file is sent to the server, which fingerprints it and discards it.",
  },
  {
    value: "record",
    label: "Check with a record file",
    description:
      "Use a record file (.json) you were given, to check its signature against this server's registered key.",
  },
];

function keyStatusLabel(status: string | null): string {
  if (status === "active") return "Active";
  if (status === "retired") return "Retired";
  return "Unknown";
}

function readBlobText(blob: Blob): Promise<string> {
  if (typeof blob.text === "function") {
    return blob.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error ?? new Error("Read failed"));
    reader.readAsText(blob);
  });
}

export function VerifyPage() {
  const [mode, setMode] = useState<VerifyMode>("private");
  const [file, setFile] = useState<File | null>(null);
  const [recordFile, setRecordFile] = useState<File | null>(null);
  const [recordFileError, setRecordFileError] = useState<string | undefined>();

  const [phase, setPhase] = useState<PagePhase>("idle");
  const [uploadPercent, setUploadPercent] = useState<number | null>(null);
  const [uploadStage, setUploadStage] = useState<"uploading" | "checking">(
    "uploading"
  );
  const [errorMsg, setErrorMsg] = useState<string | undefined>();
  const [cooldownSeconds, setCooldownSeconds] = useState<number>(0);

  const [verifyResult, setVerifyResult] = useState<VerifyResponse | null>(null);
  const [recordResult, setRecordResult] = useState<RecordCheckResponse | null>(
    null
  );
  const [checkedMode, setCheckedMode] = useState<VerifyMode>("private");

  const abortRef = useRef<AbortController | null>(null);
  const seqRef = useRef(0);
  const headlineRef = useRef<HTMLHeadingElement | null>(null);
  const errorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (cooldownSeconds <= 0) return;
    const id = window.setTimeout(() => {
      setCooldownSeconds((s) => Math.max(0, s - 1));
    }, 1000);
    return () => window.clearTimeout(id);
  }, [cooldownSeconds]);

  const handleModeChange = (nextMode: VerifyMode) => {
    abortRef.current?.abort();
    seqRef.current += 1;
    setMode(nextMode);
    setPhase("idle");
    setErrorMsg(undefined);
    setRecordFileError(undefined);
    setVerifyResult(null);
    setRecordResult(null);
  };

  const handleCancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    seqRef.current += 1;
    setPhase("idle");
    setUploadPercent(null);
  };

  const handleReset = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    seqRef.current += 1;
    setFile(null);
    setRecordFile(null);
    setRecordFileError(undefined);
    setPhase("idle");
    setErrorMsg(undefined);
    setVerifyResult(null);
    setRecordResult(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file || cooldownSeconds > 0) return;
    if (mode === "record" && !recordFile) return;

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const reqId = ++seqRef.current;

    setErrorMsg(undefined);
    setRecordFileError(undefined);
    setVerifyResult(null);
    setRecordResult(null);
    setUploadPercent(0);
    setUploadStage("uploading");
    setCheckedMode(mode);

    try {
      if (mode === "private") {
        setPhase("hashing");
        const hash = await sha256Hex(file);
        if (seqRef.current !== reqId || controller.signal.aborted) return;

        setPhase("checking");
        const res = await endpoints.verifyHash(hash, {
          signal: controller.signal,
        });
        if (seqRef.current !== reqId) return;

        setVerifyResult(res);
        setPhase("result");
        window.setTimeout(() => headlineRef.current?.focus(), 0);
        return;
      }

      if (mode === "upload") {
        setPhase("checking");
        const res = await endpoints.verifyFile(file, {
          signal: controller.signal,
          onProgress: (prog) => {
            if (seqRef.current !== reqId) return;
            if (prog.fraction !== null) {
              const pct = Math.round(prog.fraction * 100);
              setUploadPercent(pct);
              if (pct >= 100) setUploadStage("checking");
            } else {
              setUploadPercent(null);
            }
          },
        });
        if (seqRef.current !== reqId) return;

        setVerifyResult(res);
        setPhase("result");
        window.setTimeout(() => headlineRef.current?.focus(), 0);
        return;
      }

      // mode === "record"
      let recordText = "";
      try {
        recordText = await readBlobText(recordFile!);
        const parsed: unknown = JSON.parse(recordText);
        if (
          typeof parsed !== "object" ||
          parsed === null ||
          Array.isArray(parsed)
        ) {
          throw new Error("not-object");
        }
      } catch {
        if (seqRef.current !== reqId) return;
        setRecordFileError("This is not a valid record file.");
        setPhase("idle");
        return;
      }

      if (seqRef.current !== reqId || controller.signal.aborted) return;
      setPhase("checking");
      const res = await endpoints.verifyRecord(file, recordText, {
        signal: controller.signal,
        onProgress: (prog) => {
          if (seqRef.current !== reqId) return;
          if (prog.fraction !== null) {
            const pct = Math.round(prog.fraction * 100);
            setUploadPercent(pct);
            if (pct >= 100) setUploadStage("checking");
          } else {
            setUploadPercent(null);
          }
        },
      });
      if (seqRef.current !== reqId) return;

      setRecordResult(res);
      setPhase("result");
      window.setTimeout(() => headlineRef.current?.focus(), 0);
    } catch (err) {
      if (seqRef.current !== reqId) return;
      const described = describeApiError(err);
      if (!described) {
        setPhase("idle");
        return;
      }
      if (err instanceof ApiError && err.code === "rate_limited") {
        setCooldownSeconds(err.retryAfterSeconds ?? 5);
      }
      setErrorMsg(described.message);
      setPhase("error");
      window.setTimeout(() => errorRef.current?.focus(), 0);
    }
  };

  const isWorking = phase === "hashing" || phase === "checking";
  const canSubmit =
    Boolean(file) &&
    (mode !== "record" || Boolean(recordFile)) &&
    !isWorking &&
    cooldownSeconds === 0;

  return (
    <div className={styles.page}>
      <section aria-labelledby="verify-heading">
        <h1 id="verify-heading">Verify a file</h1>
        <p>Check whether a file matches a record registered on this server.</p>
      </section>

      <form className={styles.form} onSubmit={handleSubmit}>
        <RadioGroup
          legend="Verification method"
          options={MODE_OPTIONS}
          value={mode}
          onChange={handleModeChange}
          disabled={isWorking}
        />

        <FileDropzone
          label="File to verify"
          hint="Any file type can be checked."
          file={file}
          onFile={(f) => {
            setFile(f);
            setErrorMsg(undefined);
          }}
          disabled={isWorking}
          previewable
        />

        {mode === "record" && (
          <>
            <FileDropzone
              label="Record file (.json)"
              hint="Downloaded .origintrace.json file (up to 1 MB)."
              accept=".json,application/json"
              maxBytes={MAX_RECORD_FILE_BYTES}
              file={recordFile}
              onFile={(f) => {
                setRecordFile(f);
                setRecordFileError(undefined);
              }}
              error={recordFileError}
              disabled={isWorking}
            />
            <p className={styles.note}>
              This checks the record&apos;s signature. It does not check version
              history.
            </p>
          </>
        )}

        <div className={styles.actions}>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            disabled={!canSubmit}
            loading={isWorking}
          >
            Verify
          </Button>
          {isWorking && (
            <Button variant="secondary" size="lg" onClick={handleCancel}>
              Cancel
            </Button>
          )}
          {phase === "result" && (
            <Button variant="secondary" size="lg" onClick={handleReset}>
              Check another file
            </Button>
          )}
        </div>

        {cooldownSeconds > 0 && (
          <p className={styles.countdown}>
            You can try again in {cooldownSeconds} seconds.
          </p>
        )}
      </form>

      <div aria-live="polite">
        {phase === "hashing" && (
          <div className={styles.statusBox}>
            <div className={styles.statusRow}>
              <Spinner />
              <span>
                Fingerprinting this file on your device. It is not uploaded.
              </span>
            </div>
          </div>
        )}

        {phase === "checking" && (
          <div className={styles.statusBox}>
            {checkedMode === "private" ? (
              <div className={styles.statusRow}>
                <Spinner />
                <span>Checking the fingerprint against registered records.</span>
              </div>
            ) : (
              <ProgressBar
                label={
                  uploadStage === "uploading" && uploadPercent !== null
                    ? `Uploading ${uploadPercent}%`
                    : "Checking"
                }
                value={uploadStage === "uploading" ? uploadPercent : null}
              />
            )}
          </div>
        )}

        {phase === "error" && errorMsg && (
          <div ref={errorRef} tabIndex={-1} className={styles.errorRegion}>
            <InlineMessage tone="error" role="alert">
              {errorMsg}
            </InlineMessage>
          </div>
        )}

        {phase === "result" && verifyResult && (
          <>
            <p className={styles.checkedSummary}>
              What was checked:{" "}
              {checkedMode === "private"
                ? "Fingerprint on this device. Only the fingerprint was sent."
                : "Uploaded file."}
            </p>
            <OutcomeCard
              outcome={verifyResult.outcome}
              fingerprint={verifyResult.file_sha256}
              messages={verifyResult.messages}
              limitations={verifyResult.limitations}
              headlineRef={headlineRef}
            >
              {verifyResult.outcome !== "no_match" &&
                verifyResult.matches.length > 0 && (
                  <div className={styles.matches}>
                    {verifyResult.matches.map((match, idx) => (
                      <section
                        key={`${match.record_id ?? "unknown"}-${idx}`}
                        className={styles.matchCard}
                      >
                        <h3 className={styles.matchTitle}>
                          {verifyResult.matches.length > 1
                            ? `Registered record ${idx + 1} of ${verifyResult.matches.length}`
                            : "Registered record"}
                        </h3>
                        <DefinitionList
                          items={[
                            {
                              label: "Registered",
                              value: match.registered_at
                                ? formatTimestamp(match.registered_at)
                                : "Unknown",
                            },
                            {
                              label: "Registered by",
                              value:
                                match.registered_by ??
                                "Not shown by this server",
                            },
                            {
                              label: "Signing key",
                              value: keyStatusLabel(match.key_status),
                            },
                            {
                              label: "Record ID",
                              value: match.record_id ? (
                                <CodeValue value={match.record_id} />
                              ) : (
                                "Unknown"
                              ),
                            },
                          ]}
                        />
                        {match.history ? (
                          <HistoryTimeline
                            chain={match.history}
                            showRegistrant={true}
                          />
                        ) : (
                          <p className={styles.note}>
                            No version history is shown because this record
                            could not be verified.
                          </p>
                        )}
                      </section>
                    ))}
                  </div>
                )}
            </OutcomeCard>
          </>
        )}

        {phase === "result" && recordResult && (
          <>
            <p className={styles.checkedSummary}>
              What was checked: Uploaded file against a record file.
            </p>
            <OutcomeCard
              outcome={recordResult.outcome}
              fingerprint={recordResult.file_sha256}
              messages={recordResult.messages}
              limitations={recordResult.limitations}
              headlineRef={headlineRef}
            >
              <DefinitionList
                items={[
                  {
                    label: "Signature valid",
                    value: recordResult.result.signature_valid ? "Yes" : "No",
                  },
                  {
                    label: "Record intact",
                    value: recordResult.result.record_hash_valid ? "Yes" : "No",
                  },
                  {
                    label: "Signing key status",
                    value: keyStatusLabel(recordResult.key_status),
                  },
                  ...(recordResult.result.record_id
                    ? [
                        {
                          label: "Record ID",
                          value: (
                            <CodeValue value={recordResult.result.record_id} />
                          ),
                        },
                      ]
                    : []),
                ]}
              />
            </OutcomeCard>
          </>
        )}

        {phase === "result" && (verifyResult || recordResult) && (
          <div data-print-hide="true">
            <Button variant="ghost" onClick={() => window.print()}>
              Print this result
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
