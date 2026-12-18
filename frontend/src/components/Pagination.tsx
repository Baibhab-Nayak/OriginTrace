import { Link } from "react-router-dom";
import styles from "./Pagination.module.css";

export interface PaginationProps {
  currentPage: number;
  totalPages: number;
  hrefForPage: (page: number) => string;
  className?: string;
}

export function Pagination({
  currentPage,
  totalPages,
  hrefForPage,
  className,
}: PaginationProps) {
  const hasPrev = currentPage > 1;
  const hasNext = currentPage < totalPages;

  return (
    <nav
      aria-label="Pagination"
      className={className ? `${styles.nav} ${className}` : styles.nav}
    >
      {hasPrev ? (
        <Link to={hrefForPage(currentPage - 1)} className={styles.link}>
          Previous
        </Link>
      ) : (
        <span className={styles.disabled} aria-disabled="true">
          Previous
        </span>
      )}

      <span className={styles.current} aria-current="page">
        Page {currentPage} of {totalPages}
      </span>

      {hasNext ? (
        <Link to={hrefForPage(currentPage + 1)} className={styles.link}>
          Next
        </Link>
      ) : (
        <span className={styles.disabled} aria-disabled="true">
          Next
        </span>
      )}
    </nav>
  );
}
