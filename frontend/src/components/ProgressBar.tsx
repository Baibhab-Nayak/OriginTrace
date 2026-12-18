import styles from "./ProgressBar.module.css";

export interface ProgressBarProps {
  label: string;
  value?: number | null;
  className?: string;
}

export function ProgressBar({ label, value, className }: ProgressBarProps) {
  const isDeterminate = typeof value === "number" && !Number.isNaN(value);
  const clamped = isDeterminate
    ? Math.max(0, Math.min(100, Math.round(value)))
    : undefined;

  return (
    <div className={className ? `${styles.wrap} ${className}` : styles.wrap}>
      <span className={styles.label}>{label}</span>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={clamped}
        aria-valuetext={isDeterminate ? `${clamped}%` : "Working"}
        className={styles.track}
      >
        <div
          className={
            isDeterminate
              ? styles.fill
              : `${styles.fill} ${styles.indeterminate}`
          }
          style={isDeterminate ? { width: `${clamped}%` } : undefined}
        />
      </div>
    </div>
  );
}
