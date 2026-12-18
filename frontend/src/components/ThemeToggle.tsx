import { Monitor, Moon, Sun } from "lucide-react";
import { useTheme, type ThemeMode } from "../theme/ThemeContext";
import { VisuallyHidden } from "./VisuallyHidden";
import styles from "./ThemeToggle.module.css";

const OPTIONS: Array<{ value: ThemeMode; label: string; Icon: typeof Monitor }> = [
  { value: "system", label: "System theme", Icon: Monitor },
  { value: "light", label: "Light theme", Icon: Sun },
  { value: "dark", label: "Dark theme", Icon: Moon },
];

export function ThemeToggle() {
  const { mode, setMode } = useTheme();

  return (
    <div className={styles.group} role="group" aria-label="Color theme">
      {OPTIONS.map(({ value, label, Icon }) => {
        const active = mode === value;
        return (
          <button
            key={value}
            type="button"
            className={
              active ? `${styles.option} ${styles.active}` : styles.option
            }
            aria-pressed={active}
            onClick={() => setMode(value)}
          >
            <Icon size={16} aria-hidden="true" />
            <VisuallyHidden>{label}</VisuallyHidden>
          </button>
        );
      })}
    </div>
  );
}
