import { useEffect, useId, useState } from "react";
import { Menu, X } from "lucide-react";
import { NavLink, useLocation } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { Button } from "../components/Button";
import styles from "./MobileNav.module.css";

export function MobileNav() {
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const panelId = useId();
  const { status, user, logout } = useAuth();

  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open]);

  return (
    <div className={styles.wrap}>
      <button
        type="button"
        className={styles.trigger}
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={open ? "Close navigation menu" : "Open navigation menu"}
        onClick={() => setOpen((prev) => !prev)}
      >
        {open ? <X size={20} aria-hidden="true" /> : <Menu size={20} aria-hidden="true" />}
      </button>
      {open && (
        <div id={panelId} className={styles.drawer}>
          <nav className={styles.navList} aria-label="Mobile navigation">
            <NavLink to="/" end className={styles.link}>
              Verify
            </NavLink>
            <NavLink to="/register" className={styles.link}>
              Register
            </NavLink>
            <NavLink to="/records" className={styles.link}>
              My records
            </NavLink>
          </nav>
          <div className={styles.authBlock}>
            {status === "authenticated" && user ? (
              <>
                <span>{user.email}</span>
                <Button variant="secondary" onClick={() => void logout()}>
                  Log out
                </Button>
              </>
            ) : (
              <>
                <NavLink to="/login" className={styles.link}>
                  Log in
                </NavLink>
                <NavLink to="/signup" className={styles.link}>
                  Sign up
                </NavLink>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
