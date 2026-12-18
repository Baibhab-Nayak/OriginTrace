import type { HTMLAttributes } from "react";
import styles from "./Spinner.module.css";

export function Spinner({
  className,
  ...rest
}: HTMLAttributes<HTMLSpanElement>) {
  const classes = className ? `${styles.spinner} ${className}` : styles.spinner;
  return <span className={classes} aria-hidden="true" {...rest} />;
}
