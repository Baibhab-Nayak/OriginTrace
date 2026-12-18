import { useId } from "react";
import styles from "./RadioGroup.module.css";

export interface RadioOption<T extends string = string> {
  value: T;
  label: string;
  description?: string;
}

export interface RadioGroupProps<T extends string = string> {
  legend: string;
  name?: string;
  options: readonly RadioOption<T>[];
  value: T;
  onChange: (value: T) => void;
  disabled?: boolean;
  className?: string;
}

export function RadioGroup<T extends string = string>({
  legend,
  name,
  options,
  value,
  onChange,
  disabled = false,
  className,
}: RadioGroupProps<T>) {
  const autoName = useId();
  const groupName = name ?? autoName;

  return (
    <fieldset
      className={className ? `${styles.fieldset} ${className}` : styles.fieldset}
      disabled={disabled}
    >
      <legend className={styles.legend}>{legend}</legend>
      <div className={styles.options}>
        {options.map((opt) => {
          const checked = opt.value === value;
          return (
            <label
              key={opt.value}
              className={
                checked
                  ? `${styles.option} ${styles.optionSelected}`
                  : styles.option
              }
            >
              <input
                type="radio"
                name={groupName}
                value={opt.value}
                checked={checked}
                onChange={() => onChange(opt.value)}
                className={styles.radio}
              />
              <span className={styles.text}>
                <span className={styles.title}>{opt.label}</span>
                {opt.description && (
                  <span className={styles.description}>{opt.description}</span>
                )}
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
