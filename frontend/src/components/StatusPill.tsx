import type { HTMLAttributes } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Info,
  MinusCircle,
  XCircle,
} from "lucide-react";
import styles from "./StatusPill.module.css";

export type PillTone = "match" | "neutral" | "caution" | "danger" | "info";

interface StatusPillProps extends HTMLAttributes<HTMLSpanElement> {
  tone: PillTone;
  label: string;
}

export function StatusPill({
  tone,
  label,
  className,
  ...rest
}: StatusPillProps) {
  const classes = [styles.pill, styles[tone], className]
    .filter(Boolean)
    .join(" ");

  const Icon =
    tone === "match"
      ? CheckCircle2
      : tone === "neutral"
        ? MinusCircle
        : tone === "caution"
          ? AlertTriangle
          : tone === "danger"
            ? XCircle
            : Info;

  return (
    <span className={classes} {...rest}>
      <Icon size={16} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
