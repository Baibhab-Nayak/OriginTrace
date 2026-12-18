import { Fragment, type ReactNode } from "react";
import styles from "./DefinitionList.module.css";

export interface DefinitionItem {
  label: string;
  value: ReactNode;
}

export interface DefinitionListProps {
  items: readonly DefinitionItem[];
  className?: string;
}

export function DefinitionList({ items, className }: DefinitionListProps) {
  return (
    <dl className={className ? `${styles.list} ${className}` : styles.list}>
      {items.map((item) => (
        <Fragment key={item.label}>
          <dt className={styles.term}>{item.label}</dt>
          <dd className={styles.detail}>{item.value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}
