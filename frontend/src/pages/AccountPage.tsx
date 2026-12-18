import { useState, type FormEvent } from "react";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import { useAuth } from "../auth/AuthContext";
import { Button } from "../components/Button";
import { InlineMessage } from "../components/InlineMessage";
import { TextField } from "../components/TextField";
import { describeApiError } from "../lib/errors";
import styles from "./AccountPage.module.css";

export function AccountPage() {
  const { user, logoutAll } = useAuth();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const [currentError, setCurrentError] = useState<string | null>(null);
  const [newError, setNewError] = useState<string | null>(null);
  const [confirmError, setConfirmError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [confirmLogoutAll, setConfirmLogoutAll] = useState(false);
  const [loggingOutAll, setLoggingOutAll] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setCurrentError(null);
    setNewError(null);
    setConfirmError(null);
    setFormError(null);
    setSuccessMsg(null);

    let hasErr = false;
    if (!currentPassword) {
      setCurrentError("Enter your current password.");
      hasErr = true;
    }
    if (newPassword.length < 10) {
      setNewError("New password must be at least 10 characters.");
      hasErr = true;
    }
    if (confirmPassword !== newPassword) {
      setConfirmError("Passwords do not match.");
      hasErr = true;
    }
    if (hasErr) return;

    setSubmitting(true);
    try {
      await endpoints.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setSuccessMsg(
        "Password updated. Any other active sessions have been signed out."
      );
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 403) {
          setCurrentError(err.message);
          return;
        }
        if (err.status === 422 && err.fields && err.fields.length > 0) {
          let mapped = false;
          for (const f of err.fields) {
            if (f.field === "body.current_password") {
              setCurrentError(f.problem);
              mapped = true;
            } else if (f.field === "body.new_password") {
              setNewError(f.problem);
              mapped = true;
            }
          }
          if (mapped) return;
        }
      }
      const described = describeApiError(err);
      setFormError(
        described?.message ?? "Could not update your password."
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleLogoutAll() {
    setLoggingOutAll(true);
    try {
      await logoutAll();
    } finally {
      setLoggingOutAll(false);
    }
  }

  return (
    <div className={styles.page}>
      <section aria-labelledby="account-heading">
        <h1 id="account-heading" className={styles.title}>
          Account security
        </h1>
        {user && <p className={styles.subtitle}>Signed in as {user.email}</p>}
      </section>

      <section className={styles.card} aria-labelledby="pw-heading">
        <h2 id="pw-heading" className={styles.sectionTitle}>
          Change password
        </h2>

        {successMsg && (
          <InlineMessage tone="success" role="status">
            {successMsg}
          </InlineMessage>
        )}
        {formError && (
          <InlineMessage tone="error" role="alert">
            {formError}
          </InlineMessage>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} className={styles.form}>
          <TextField
            label="Current password"
            type="password"
            autoComplete="current-password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            error={currentError ?? undefined}
          />
          <TextField
            label="New password"
            type="password"
            autoComplete="new-password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            error={newError ?? undefined}
          />
          <TextField
            label="Confirm new password"
            type="password"
            autoComplete="new-password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            error={confirmError ?? undefined}
          />
          <div className={styles.actions}>
            <Button type="submit" variant="primary" loading={submitting}>
              Update password
            </Button>
          </div>
        </form>
      </section>

      <section className={styles.card} aria-labelledby="sessions-heading">
        <h2 id="sessions-heading" className={styles.sectionTitle}>
          Active sessions
        </h2>
        <p className={styles.copy}>
          Sign out of all devices and revoke every active session token for this
          account.
        </p>

        {!confirmLogoutAll ? (
          <div>
            <Button
              variant="secondary"
              onClick={() => setConfirmLogoutAll(true)}
            >
              Log out everywhere
            </Button>
          </div>
        ) : (
          <div className={styles.confirmRow} role="region" aria-label="Confirm sign out">
            <Button
              variant="primary"
              loading={loggingOutAll}
              onClick={() => void handleLogoutAll()}
            >
              Confirm log out everywhere
            </Button>
            <Button
              variant="ghost"
              disabled={loggingOutAll}
              onClick={() => setConfirmLogoutAll(false)}
            >
              Cancel
            </Button>
          </div>
        )}
      </section>
    </div>
  );
}
