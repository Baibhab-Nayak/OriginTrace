import { forwardRef, useId, type TextareaHTMLAttributes } from "react";
import styles from "./TextArea.module.css";

export interface TextAreaProps
  extends Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, "id"> {
  label: string;
  hint?: string;
  error?: string;
  maxCount?: number;
  id?: string;
}

export const TextArea = forwardRef<HTMLTextAreaElement, TextAreaProps>(
  function TextArea(
    {
      label,
      hint,
      error,
      required,
      maxCount,
      value,
      id,
      className,
      ...rest
    },
    ref
  ) {
    const generatedId = useId();
    const areaId = id ?? generatedId;
    const hintId = `${areaId}-hint`;
    const errorId = `${areaId}-error`;

    const describedBy = [hint ? hintId : null, error ? errorId : null]
      .filter(Boolean)
      .join(" ");

    const currentLen = typeof value === "string" ? Array.from(value).length : 0;
    const nearLimit =
      maxCount !== undefined && maxCount - currentLen <= 20;

    return (
      <div className={className ? `${styles.field} ${className}` : styles.field}>
        <label className={styles.label} htmlFor={areaId}>
          {label}
          {required && (
            <span className={styles.required} aria-hidden="true">
              *
            </span>
          )}
        </label>
        <textarea
          ref={ref}
          id={areaId}
          value={value}
          required={required}
          className={
            error ? `${styles.textarea} ${styles.invalid}` : styles.textarea
          }
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy || undefined}
          {...rest}
        />
        {(hint || maxCount !== undefined) && (
          <div className={styles.metaRow}>
            {hint && (
              <span id={hintId} className={styles.hint}>
                {hint}
              </span>
            )}
            {maxCount !== undefined && (
              <span
                className={styles.counter}
                aria-live={nearLimit ? "polite" : "off"}
              >
                {currentLen} / {maxCount}
              </span>
            )}
          </div>
        )}
        {error && (
          <span id={errorId} className={styles.error} role="alert">
            {error}
          </span>
        )}
      </div>
    );
  }
);
