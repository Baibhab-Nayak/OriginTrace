import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import type {
  Envelope,
  RecordSummary,
  RegisterRecordResponse,
  RegisterVersionResponse,
} from "../api/types";
import { Button } from "../components/Button";
import { CodeValue } from "../components/CodeValue";
import { DefinitionList } from "../components/DefinitionList";
import { FileDropzone } from "../components/FileDropzone";
import { InlineMessage } from "../components/InlineMessage";
import { ProgressBar } from "../components/ProgressBar";
import { RadioGroup, type RadioOption } from "../components/RadioGroup";
import { Select } from "../components/Select";
import { Skeleton } from "../components/Skeleton";
import { TextArea } from "../components/TextArea";
import { TextField } from "../components/TextField";
import { downloadJson, recordFilename } from "../lib/download";
import { describeApiError } from "../lib/errors";
import { MAX_REGISTER_BYTES, sniffImageType } from "../lib/files";
import { formatTimestamp, shortHash } from "../lib/format";
import {
  relationshipLabel,
  VERSION_RELATIONSHIPS,
} from "../lib/relationships";
import { cleanLabel } from "../lib/validation";
import styles from "./RegisterPage.module.css";

type VersionMode = "original" | "version";

const VERSION_OPTIONS: readonly RadioOption<VersionMode>[] = [
  { value: "original", label: "No, this is an original" },
  { value: "version", label: "Yes, it is a new version" },
];

type ReceiptData =
  | { kind: "original"; data: RegisterRecordResponse }
  | { kind: "version"; data: RegisterVersionResponse };

export function RegisterPage() {
  const [searchParams] = useSearchParams();
  const initialParentParam = searchParams.get("parent");

  const [file, setFile] = useState<File | null>(null);
  const [fileError, setFileError] = useState<string | undefined>();
  const [sniffedValid, setSniffedValid] = useState<boolean>(false);

  const [registeredBy, setRegisteredBy] = useState("");
  const [registeredByError, setRegisteredByError] = useState<
    string | undefined
  >();
  const [note, setNote] = useState("");
  const [noteError, setNoteError] = useState<string | undefined>();

  const [versionMode, setVersionMode] = useState<VersionMode>(
    initialParentParam ? "version" : "original"
  );
  const [parentId, setParentId] = useState(initialParentParam ?? "");
  const [relationship, setRelationship] = useState(
    VERSION_RELATIONSHIPS[0]?.value ?? "edit"
  );
  const [relationshipError, setRelationshipError] = useState<
    string | undefined
  >();

  const [parentsLoading, setParentsLoading] = useState(false);
  const [parents, setParents] = useState<RecordSummary[]>([]);
  const [parentsTotal, setParentsTotal] = useState(0);
  const [preselectedParent, setPreselectedParent] = useState<Envelope | null>(
    null
  );
  const [parentNotice, setParentNotice] = useState<string | undefined>();

  const [submitting, setSubmitting] = useState(false);
  const [uploadPercent, setUploadPercent] = useState<number | null>(null);
  const [uploadStage, setUploadStage] = useState<"uploading" | "saving">(
    "uploading"
  );
  const [formError, setFormError] = useState<string | undefined>();
  const [isDuplicate, setIsDuplicate] = useState(false);
  const [receipt, setReceipt] = useState<ReceiptData | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const seqRef = useRef(0);
  const registeredByRef = useRef<HTMLInputElement>(null);
  const noteRef = useRef<HTMLTextAreaElement>(null);
  const errorRef = useRef<HTMLDivElement>(null);
  const receiptHeadingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!initialParentParam) return;
    const controller = new AbortController();
    endpoints
      .getRecord(initialParentParam, { signal: controller.signal })
      .then((env) => {
        setPreselectedParent(env);
        setVersionMode("version");
        setParentId(initialParentParam);
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 404) {
          setParentNotice("That record was not found.");
          setVersionMode("original");
          setParentId("");
          setPreselectedParent(null);
        }
      });
    return () => controller.abort();
  }, [initialParentParam]);

  useEffect(() => {
    if (versionMode !== "version") return;
    const controller = new AbortController();
    setParentsLoading(true);
    endpoints
      .listMyRecords({ limit: 100, offset: 0 }, { signal: controller.signal })
      .then((page) => {
        setParents(page.items);
        setParentsTotal(page.total);
        if (!parentId && page.items[0]) {
          setParentId(page.items[0].record_id);
        }
      })
      .catch(() => {
        // Handled on submit if missing.
      })
      .finally(() => {
        if (!controller.signal.aborted) setParentsLoading(false);
      });
    return () => controller.abort();
  }, [versionMode, parentId]);

  const handleFileChange = async (chosen: File | null) => {
    setFile(chosen);
    setFileError(undefined);
    setSniffedValid(false);
    if (!chosen) return;

    const mime = await sniffImageType(chosen);
    if (!mime) {
      setFileError("This file does not look like a JPEG, PNG or WebP image.");
      setSniffedValid(false);
      return;
    }
    setSniffedValid(true);
  };

  const handleCancel = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    seqRef.current += 1;
    setSubmitting(false);
  };

  const handleReset = () => {
    abortRef.current?.abort();
    seqRef.current += 1;
    setFile(null);
    setFileError(undefined);
    setSniffedValid(false);
    setRegisteredBy("");
    setRegisteredByError(undefined);
    setNote("");
    setNoteError(undefined);
    setVersionMode("original");
    setParentId("");
    setPreselectedParent(null);
    setParentNotice(undefined);
    setFormError(undefined);
    setIsDuplicate(false);
    setReceipt(null);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;

    setFileError(undefined);
    setRegisteredByError(undefined);
    setNoteError(undefined);
    setRelationshipError(undefined);
    setFormError(undefined);
    setIsDuplicate(false);

    let hasInvalid = false;
    if (!file) {
      setFileError("Choose a JPEG, PNG, or WebP image file.");
      hasInvalid = true;
    } else if (!sniffedValid) {
      setFileError("This file does not look like a JPEG, PNG or WebP image.");
      hasInvalid = true;
    }

    const byCheck = cleanLabel(registeredBy, {
      field: "Registered by",
      min: 1,
      max: 200,
    });
    if (!byCheck.ok) {
      setRegisteredByError(byCheck.message);
      if (!hasInvalid) registeredByRef.current?.focus();
      hasInvalid = true;
    }

    let cleanedNote: string | undefined;
    if (note.trim().length > 0 || note.length > 0) {
      const noteCheck = cleanLabel(note, {
        field: "Note",
        min: 0,
        max: 500,
        allowNewlines: true,
      });
      if (!noteCheck.ok) {
        setNoteError(noteCheck.message);
        if (!hasInvalid) noteRef.current?.focus();
        hasInvalid = true;
      } else if (noteCheck.value.length > 0) {
        cleanedNote = noteCheck.value;
      }
    }

    if (versionMode === "version" && !parentId) {
      setFormError("Select a previous version first.");
      hasInvalid = true;
    }

    if (hasInvalid || !file || !byCheck.ok) {
      return;
    }

    const formData = new FormData();
    formData.append("file", file);
    formData.append("registered_by", byCheck.value);
    if (cleanedNote) {
      formData.append("note", cleanedNote);
    }
    if (versionMode === "version") {
      formData.append("relationship", relationship);
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const reqId = ++seqRef.current;

    setSubmitting(true);
    setUploadPercent(0);
    setUploadStage("uploading");

    try {
      const onProgress = (prog: { fraction: number | null }) => {
        if (seqRef.current !== reqId) return;
        if (prog.fraction !== null) {
          const pct = Math.round(prog.fraction * 100);
          setUploadPercent(pct);
          if (pct >= 100) setUploadStage("saving");
        } else {
          setUploadPercent(null);
        }
      };

      if (versionMode === "original") {
        const data = await endpoints.registerRecord(formData, {
          signal: controller.signal,
          onProgress,
        });
        if (seqRef.current !== reqId) return;
        setReceipt({ kind: "original", data });
      } else {
        const data = await endpoints.registerVersion(parentId, formData, {
          signal: controller.signal,
          onProgress,
        });
        if (seqRef.current !== reqId) return;
        setReceipt({ kind: "version", data });
      }
      window.setTimeout(() => receiptHeadingRef.current?.focus(), 0);
    } catch (err) {
      if (seqRef.current !== reqId) return;
      const described = describeApiError(err);
      if (!described) return;

      if (err instanceof ApiError && err.code === "duplicate_record") {
        setIsDuplicate(true);
      }

      if (described.fields?.length) {
        let focused = false;
        for (const f of described.fields) {
          if (f.field.endsWith("registered_by")) {
            setRegisteredByError(f.problem);
            if (!focused) {
              registeredByRef.current?.focus();
              focused = true;
            }
          } else if (f.field.endsWith("note")) {
            setNoteError(f.problem);
            if (!focused) {
              noteRef.current?.focus();
              focused = true;
            }
          } else if (f.field.endsWith("relationship")) {
            setRelationshipError(f.problem);
          } else if (f.field.endsWith("file")) {
            setFileError(f.problem);
          }
        }
        if (!focused) {
          setFormError(described.message);
          window.setTimeout(() => errorRef.current?.focus(), 0);
        }
      } else {
        setFormError(described.message);
        window.setTimeout(() => errorRef.current?.focus(), 0);
      }
    } finally {
      if (seqRef.current === reqId) {
        setSubmitting(false);
      }
    }
  };

  if (receipt) {
    const recId = receipt.data.record_id;
    const envelope = receipt.data.envelope;
    const relLabel =
      receipt.kind === "version"
        ? relationshipLabel(receipt.data.relationship)
        : relationshipLabel("original");

    return (
      <div className={styles.page}>
        <section className={styles.receipt} aria-labelledby="receipt-heading">
          <h1
            id="receipt-heading"
            ref={receiptHeadingRef}
            tabIndex={-1}
            className={styles.receiptTitle}
          >
            File registered
          </h1>

          <DefinitionList
            items={[
              {
                label: "Record ID",
                value: (
                  <div>
                    <CodeValue value={recId} />
                    <Link to={`/records/${recId}`}>View record</Link>
                  </div>
                ),
              },
              {
                label: "File fingerprint (SHA-256)",
                value: <CodeValue value={receipt.data.file_sha256} />,
              },
              {
                label: "Signing key ID",
                value: <CodeValue value={receipt.data.key_id} />,
              },
              {
                label: "Relationship",
                value: relLabel,
              },
            ]}
          />

          <p>
            Keep the record file. Together with your image it lets anyone verify
            the file without logging in.
          </p>

          <div className={styles.actions}>
            <Button
              variant="primary"
              onClick={() => downloadJson(recordFilename(recId), envelope)}
            >
              Download record file
            </Button>
            <Button as="link" to={`/records/${recId}`} variant="secondary">
              View history
            </Button>
            <Button variant="ghost" onClick={handleReset}>
              Register another file
            </Button>
          </div>
        </section>
      </div>
    );
  }

  const canSubmit = Boolean(file) && sniffedValid && !submitting;

  return (
    <div className={styles.page}>
      <section aria-labelledby="register-heading">
        <h1 id="register-heading">Register a file</h1>
        <p>Create a signed provenance record for a JPEG, PNG, or WebP image.</p>
      </section>

      {parentNotice && <InlineMessage tone="warning">{parentNotice}</InlineMessage>}

      <form className={styles.form} onSubmit={handleSubmit} noValidate>
        {formError && (
          <div ref={errorRef} tabIndex={-1} className={styles.errorRegion}>
            <InlineMessage tone="error" role="alert">
              <span>{formError}</span>
              {isDuplicate && (
                <Link to="/records" className={styles.inlineLink}>
                  View my records
                </Link>
              )}
            </InlineMessage>
          </div>
        )}

        <FileDropzone
          label="Image file"
          hint="JPEG, PNG or WebP, up to 20 MB."
          accept="image/jpeg,image/png,image/webp"
          maxBytes={MAX_REGISTER_BYTES}
          file={file}
          onFile={handleFileChange}
          error={fileError}
          disabled={submitting}
          previewable
        />

        <TextField
          ref={registeredByRef}
          label="Registered by"
          hint="A name or label for this record. It is not verified, and it may be shown to anyone who verifies this file."
          required
          value={registeredBy}
          onChange={(e) => setRegisteredBy(e.target.value)}
          error={registeredByError}
          disabled={submitting}
        />

        <TextArea
          ref={noteRef}
          label="Note"
          hint="Optional note (up to 500 characters)."
          maxCount={500}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          error={noteError}
          disabled={submitting}
        />

        <RadioGroup
          legend="Is this a new version of a file you already registered?"
          options={VERSION_OPTIONS}
          value={versionMode}
          onChange={setVersionMode}
          disabled={submitting}
        />

        {versionMode === "version" && (
          <div className={styles.versionBox}>
            {preselectedParent && (
              <div className={styles.parentSummary}>
                <DefinitionList
                  items={[
                    {
                      label: "Selected parent",
                      value: shortHash(preselectedParent.record.file_sha256),
                    },
                    {
                      label: "Registered",
                      value: formatTimestamp(
                        preselectedParent.record.registered_at
                      ),
                    },
                    {
                      label: "Registered by",
                      value: preselectedParent.record.registered_by,
                    },
                  ]}
                />
              </div>
            )}

            {parentsLoading ? (
              <Skeleton height="2.75rem" />
            ) : parents.length === 0 ? (
              <p className={styles.note}>You have no registered records yet.</p>
            ) : (
              <>
                <Select
                  label="Previous version"
                  value={parentId}
                  onChange={(e) => setParentId(e.target.value)}
                  options={parents.map((p) => ({
                    value: p.record_id,
                    label: `${formatTimestamp(p.registered_at)} · ${shortHash(p.file_sha256)} · ${relationshipLabel(p.relationship)}`,
                  }))}
                  disabled={submitting}
                />
                {parentsTotal > 100 && (
                  <p className={styles.note}>
                    Showing your 100 most recent records.
                  </p>
                )}
              </>
            )}

            <Select
              label="How was it changed?"
              value={relationship}
              onChange={(e) => setRelationship(e.target.value)}
              options={VERSION_RELATIONSHIPS}
              error={relationshipError}
              disabled={submitting}
            />

            <p className={styles.note}>
              You are declaring this relationship. OriginTrace cannot detect
              changes that were not registered.
            </p>
          </div>
        )}

        {submitting && (
          <ProgressBar
            label={
              uploadStage === "uploading" && uploadPercent !== null
                ? `Uploading ${uploadPercent}%`
                : "Signing and saving"
            }
            value={uploadStage === "uploading" ? uploadPercent : null}
          />
        )}

        <div className={styles.actions}>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            disabled={!canSubmit}
            loading={submitting}
          >
            Register file
          </Button>
          {submitting && (
            <Button variant="secondary" size="lg" onClick={handleCancel}>
              Cancel
            </Button>
          )}
        </div>

        <p className={styles.note}>
          GPS coordinates are never stored in a record. Only whether the photo
          had location data is noted. OriginTrace does not keep your image.
        </p>
      </form>
    </div>
  );
}
