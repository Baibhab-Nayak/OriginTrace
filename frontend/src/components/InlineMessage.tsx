import type { HTMLAttributes, ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, XCircle } from "lucide-react";
import styles from "./InlineMessage.module.css";

export type MessageTone = "info" | "success" | "warning" | "error";

interface InlineMessageProps extends HTMLAttributes<HTMLDivElement> {
  tone: MessageTone;
  children: ReactNode;
}

export function InlineMessage({
  tone,
  children,
  className,
  role,
  ...rest
}: InlineMessageProps) {
  const classes = [styles.box, styles[tone], className]
    .filter(Boolean)
    .join(" ");

  const Icon =
    tone === "success"
      ? CheckCircle2
      : tone === "warning"
        ? AlertTriangle
        : tone === "error"
          ? XCircle
          : Info;

  const computedRole = role ?? (tone === "error" || tone === "warning" ? "alert" : "status");

  return (
    <div className={classes} role={computedRole} {...rest}>
      <Icon size={18} className={styles.icon} aria-hidden="true" />
      <div className={styles.content}>{children}</div>
    </div>
  );
}
