import {
  useEffect,
  useId,
  useRef,
  useState,
  type ChangeEvent,
  type DragEvent,
} from "react";
import { Upload } from "lucide-react";
import { sniffImageType } from "../lib/files";
import { formatBytes } from "../lib/format";
import { Button } from "./Button";
import { InlineMessage } from "./InlineMessage";
import { VisuallyHidden } from "./VisuallyHidden";
import styles from "./FileDropzone.module.css";

export interface FileDropzoneProps {
  label: string;
  hint?: string;
  accept?: string;
  maxBytes?: number;
  file: File | null;
  onFile: (file: File | null) => void;
  disabled?: boolean;
  error?: string;
  previewable?: boolean;
  className?: string;
}

function truncateMiddle(name: string, maxLen = 40): string {
  if (name.length <= maxLen) return name;
  const keep = Math.floor((maxLen - 1) / 2);
  return `${name.slice(0, keep)}…${name.slice(-keep)}`;
}

export function FileDropzone({
  label,
  hint,
  accept,
  maxBytes,
  file,
  onFile,
  disabled = false,
  error,
  previewable = false,
  className,
}: FileDropzoneProps) {
  const inputId = useId();
  const hintId = `${inputId}-hint`;
  const errorId = `${inputId}-error`;
  const inputRef = useRef<HTMLInputElement>(null);

  const [dragOver, setDragOver] = useState(false);
  const [multiNotice, setMultiNotice] = useState(false);
  const [localError, setLocalError] = useState<string | undefined>();
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [previewHidden, setPreviewHidden] = useState(false);

  useEffect(() => {
    let active = true;
    let objectUrl: string | null = null;
    setPreviewHidden(false);

    if (!file || !previewable) {
      setPreviewUrl(null);
      return undefined;
    }

    sniffImageType(file)
      .then((mime) => {
        if (!active || !mime) {
          if (active) setPreviewUrl(null);
          return;
        }
        objectUrl = URL.createObjectURL(file);
        setPreviewUrl(objectUrl);
      })
      .catch(() => {
        if (active) setPreviewUrl(null);
      });

    return () => {
      active = false;
      if (objectUrl) {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [file, previewable]);

  const handleSelected = (files: FileList | null) => {
    if (disabled || !files || files.length === 0) return;
    setMultiNotice(files.length > 1);
    const chosen = files[0];
    if (!chosen) return;

    if (maxBytes !== undefined && chosen.size > maxBytes) {
      setLocalError(
        `This file is too large (${formatBytes(chosen.size)}). Maximum allowed is ${formatBytes(maxBytes)}.`
      );
      if (inputRef.current) inputRef.current.value = "";
      return;
    }

    setLocalError(undefined);
    onFile(chosen);
  };

  const handleInputChange = (e: ChangeEvent<HTMLInputElement>) => {
    handleSelected(e.target.files);
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    if (!disabled) setDragOver(true);
  };

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragOver(false);
    if (disabled) return;
    handleSelected(e.dataTransfer.files);
  };

  const handleRemove = () => {
    setLocalError(undefined);
    setMultiNotice(false);
    if (inputRef.current) {
      inputRef.current.value = "";
    }
    onFile(null);
  };

  const effectiveError = error ?? localError;
  const describedBy = [
    hint ? hintId : null,
    effectiveError ? errorId : null,
  ]
    .filter(Boolean)
    .join(" ");

  const zoneClasses = [
    styles.zone,
    dragOver ? styles.dragOver : "",
    disabled ? styles.disabled : "",
    effectiveError ? styles.invalid : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className={className ? `${styles.wrap} ${className}` : styles.wrap}>
      <label htmlFor={inputId} className={styles.label}>
        {label}
      </label>

      <div
        className={zoneClasses}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept={accept}
          disabled={disabled}
          className={styles.input}
          aria-describedby={describedBy || undefined}
          aria-invalid={effectiveError ? true : undefined}
          onChange={handleInputChange}
        />

        {file ? (
          <div className={styles.selectedRow}>
            <div className={styles.fileMeta}>
              <span className={styles.fileName} title={file.name}>
                {truncateMiddle(file.name)}
              </span>
              <span className={styles.fileSize}>{formatBytes(file.size)}</span>
            </div>
            <Button
              variant="ghost"
              disabled={disabled}
              onClick={handleRemove}
            >
              Remove
            </Button>
          </div>
        ) : (
          <div className={styles.emptyRow}>
            <Button
              variant="secondary"
              disabled={disabled}
              onClick={() => inputRef.current?.click()}
            >
              <Upload size={16} aria-hidden="true" />
              <span>Choose file</span>
            </Button>
            <span className={styles.hint}>or drag and drop a file here</span>
          </div>
        )}

        {previewUrl && !previewHidden && (
          <img
            src={previewUrl}
            alt="Preview of the selected image"
            className={styles.preview}
            onError={() => setPreviewHidden(true)}
          />
        )}
      </div>

      {hint && (
        <span id={hintId} className={styles.hint}>
          {hint}
        </span>
      )}

      {multiNotice && (
        <InlineMessage tone="info">
          Only one file can be used at a time.
        </InlineMessage>
      )}

      {effectiveError && (
        <span id={errorId} className={styles.error} role="alert">
          {effectiveError}
        </span>
      )}

      <VisuallyHidden aria-live="polite">
        {file ? `File selected: ${file.name}` : ""}
      </VisuallyHidden>
    </div>
  );
}
