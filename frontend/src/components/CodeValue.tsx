import type { HTMLAttributes } from "react";
import { shortHash } from "../lib/format";
import { CopyButton } from "./CopyButton";
import styles from "./CodeValue.module.css";

interface CodeValueProps extends HTMLAttributes<HTMLDivElement> {
  value: string;
  label?: string;
  truncate?: boolean;
}

export function CodeValue({
  value,
  label,
  truncate = false,
  className,
  ...rest
}: CodeValueProps) {
  const displayValue = truncate ? shortHash(value) : value;
  const classes = className ? `${styles.wrap} ${className}` : styles.wrap;

  return (
    <div className={classes} {...rest}>
      {label && <span className={styles.label}>{label}</span>}
      <div className={styles.row}>
        <code className={styles.code} title={truncate ? value : undefined}>
          {displayValue}
        </code>
        <CopyButton value={value} aria-label={label ? `Copy ${label}` : "Copy value"} />
      </div>
    </div>
  );
}
