import { Component, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { Button } from "./Button";
import styles from "./ErrorBoundary.module.css";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidCatch(): void {
    // Intentionally silent: never log or display internal error details.
  }

  render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div role="alert" className={styles.box}>
          <h1 className={styles.heading}>This page could not be displayed</h1>
          <p className={styles.text}>
            An unexpected display issue occurred. You can reload the page or
            return to verification.
          </p>
          <div className={styles.actions}>
            <Button
              variant="primary"
              onClick={() => window.location.reload()}
            >
              Reload page
            </Button>
            <Link to="/" className={styles.link}>
              Go to Verify
            </Link>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
