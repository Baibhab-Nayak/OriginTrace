import { Link } from "react-router-dom";
import { LIMITATIONS } from "../lib/outcomes";
import styles from "./Footer.module.css";

export function Footer() {
  return (
    <footer className={styles.footer}>
      <div className={styles.inner}>
        <p className={styles.line}>{LIMITATIONS[0]}</p>
        <p className={styles.line}>Prototype, not for evidentiary use.</p>
        <nav aria-label="Footer" className={styles.links} data-print-hide="true">
          <Link to="/how-it-works" className={styles.link}>
            How it works
          </Link>
          <Link to="/keys" className={styles.link}>
            Public keys
          </Link>
        </nav>
      </div>
    </footer>
  );
}
