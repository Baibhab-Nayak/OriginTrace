import { useRef, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { ApiError } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { Button } from "../components/Button";
import { InlineMessage } from "../components/InlineMessage";
import { TextField } from "../components/TextField";
import styles from "./AuthForm.module.css";

function isValidEmail(value: string): boolean {
  const trimmed = value.trim();
  const parts = trimmed.split("@");
  return (
    parts.length === 2 &&
    (parts[0]?.length ?? 0) > 0 &&
    (parts[1]?.length ?? 0) > 0
  );
}

export function SignupPage() {
  const { signup } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const fromState = (location.state as { from?: { pathname?: string } } | null)
    ?.from?.pathname;
  const redirectTo = fromState || "/records";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [emailError, setEmailError] = useState<string | undefined>();
  const [passwordError, setPasswordError] = useState<string | undefined>();
  const [confirmError, setConfirmError] = useState<string | undefined>();
  const [formError, setFormError] = useState<string | undefined>();
  const [submitting, setSubmitting] = useState(false);

  const emailRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);
  const errorRef = useRef<HTMLDivElement>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting) return;

    setEmailError(undefined);
    setPasswordError(undefined);
    setConfirmError(undefined);
    setFormError(undefined);

    let firstInvalid: "email" | "password" | "confirm" | null = null;
    if (!isValidEmail(email)) {
      setEmailError("Enter a valid email address.");
      firstInvalid = "email";
    }
    if (password.length < 10 || password.length > 128) {
      setPasswordError("Password must be between 10 and 128 characters.");
      if (!firstInvalid) firstInvalid = "password";
    }
    if (confirm !== password) {
      setConfirmError("Passwords must match.");
      if (!firstInvalid) firstInvalid = "confirm";
    }

    if (firstInvalid === "email") {
      emailRef.current?.focus();
      return;
    }
    if (firstInvalid === "password") {
      passwordRef.current?.focus();
      return;
    }
    if (firstInvalid === "confirm") {
      confirmRef.current?.focus();
      return;
    }

    setSubmitting(true);
    try {
      await signup(email.trim(), password);
      navigate(redirectTo, { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 409) {
          setFormError("An account with this email already exists.");
          errorRef.current?.focus();
        } else if (err.status === 422 && err.fields?.length) {
          let focused = false;
          for (const f of err.fields) {
            if (f.field.endsWith("email")) {
              setEmailError(f.problem);
              if (!focused) {
                emailRef.current?.focus();
                focused = true;
              }
            } else if (f.field.endsWith("password")) {
              setPasswordError(f.problem);
              if (!focused) {
                passwordRef.current?.focus();
                focused = true;
              }
            }
          }
          if (!focused) {
            setFormError(err.message);
            errorRef.current?.focus();
          }
        } else {
          setFormError(err.message);
          errorRef.current?.focus();
        }
      } else {
        setFormError("Could not reach the server. Check your connection and try again.");
        errorRef.current?.focus();
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <section className={styles.container} aria-labelledby="signup-heading">
      <h1 id="signup-heading">Sign up</h1>
      <form className={styles.form} onSubmit={handleSubmit} noValidate>
        {formError && (
          <div ref={errorRef} tabIndex={-1} className={styles.errorRegion}>
            <InlineMessage tone="error" role="alert">
              {formError}
            </InlineMessage>
          </div>
        )}
        <TextField
          ref={emailRef}
          label="Email"
          type="email"
          name="email"
          autoComplete="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          error={emailError}
        />
        <TextField
          ref={passwordRef}
          label="Password"
          type="password"
          name="password"
          autoComplete="new-password"
          hint="10 to 128 characters."
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={passwordError}
        />
        <TextField
          ref={confirmRef}
          label="Confirm password"
          type="password"
          name="confirmPassword"
          autoComplete="new-password"
          required
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={confirmError}
        />
        <Button type="submit" variant="primary" size="lg" loading={submitting}>
          Create account
        </Button>
      </form>
      <p className={styles.footerLink}>
        Already have an account? <Link to="/login">Log in</Link>
      </p>
    </section>
  );
}
