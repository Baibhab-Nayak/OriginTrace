import { useId, useState, type HTMLAttributes, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import styles from "./Disclosure.module.css";

interface DisclosureProps extends HTMLAttributes<HTMLDivElement> {
  label: string;
  defaultOpen?: boolean;
  children: ReactNode;
}

export function Disclosure({
  label,
  defaultOpen = false,
  children,
  className,
  ...rest
}: DisclosureProps) {
  const [open, setOpen] = useState(defaultOpen);
  const triggerId = useId();
  const panelId = useId();

  return (
    <div
      className={className ? `${styles.wrap} ${className}` : styles.wrap}
      {...rest}
    >
      <button
        id={triggerId}
        type="button"
        className={styles.trigger}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((prev) => !prev)}
      >
        <span>{label}</span>
        <ChevronDown
          size={18}
          className={
            open
              ? `${styles.chevron} ${styles.chevronOpen}`
              : styles.chevron
          }
          aria-hidden="true"
        />
      </button>
      <div
        id={panelId}
        role="region"
        aria-labelledby={triggerId}
        hidden={!open}
        className={
          open ? `${styles.panel} ${styles.panelOpen}` : styles.panel
        }
      >
        <div className={styles.inner}>
          <div className={styles.body}>{children}</div>
        </div>
      </div>
    </div>
  );
}
