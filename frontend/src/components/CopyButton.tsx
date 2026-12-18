import { useEffect, useRef, useState, type ButtonHTMLAttributes } from "react";
import { Check, Copy } from "lucide-react";
import { VisuallyHidden } from "./VisuallyHidden";
import styles from "./CopyButton.module.css";

interface CopyButtonProps
  extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, "onClick"> {
  value: string;
  label?: string;
}

function fallbackCopy(text: string): boolean {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    document.body.removeChild(textarea);
  }
  return ok;
}

export function CopyButton({
  value,
  label = "Copy",
  className,
  ...rest
}: CopyButtonProps) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (timerRef.current !== undefined) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const scheduleReset = () => {
    if (timerRef.current !== undefined) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => {
      setStatus("idle");
    }, 2000);
  };

  const handleCopy = async () => {
    let success = false;
    try {
      if (
        typeof navigator !== "undefined" &&
        navigator.clipboard &&
        typeof navigator.clipboard.writeText === "function"
      ) {
        await navigator.clipboard.writeText(value);
        success = true;
      } else {
        success = fallbackCopy(value);
      }
    } catch {
      success = fallbackCopy(value);
    }

    setStatus(success ? "copied" : "failed");
    scheduleReset();
  };

  const text =
    status === "copied" ? "Copied" : status === "failed" ? "Copy failed" : label;

  return (
    <>
      <button
        type="button"
        className={className ? `${styles.button} ${className}` : styles.button}
        onClick={handleCopy}
        {...rest}
      >
        {status === "copied" ? (
          <Check size={14} aria-hidden="true" />
        ) : (
          <Copy size={14} aria-hidden="true" />
        )}
        <span>{text}</span>
      </button>
      <VisuallyHidden aria-live="polite">
        {status === "copied"
          ? "Copied to clipboard"
          : status === "failed"
            ? "Copy failed"
            : ""}
      </VisuallyHidden>
    </>
  );
}
