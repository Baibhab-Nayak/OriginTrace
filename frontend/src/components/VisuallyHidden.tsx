import type { HTMLAttributes, ReactNode } from "react";
import styles from "./VisuallyHidden.module.css";

interface VisuallyHiddenProps extends HTMLAttributes<HTMLSpanElement> {
  children: ReactNode;
}

export function VisuallyHidden({
  children,
  className,
  ...rest
}: VisuallyHiddenProps) {
  const classes = className ? `${styles.hidden} ${className}` : styles.hidden;
  return (
    <span className={classes} {...rest}>
      {children}
    </span>
  );
}
