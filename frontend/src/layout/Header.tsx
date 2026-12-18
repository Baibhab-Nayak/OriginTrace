import { Link, NavLink } from "react-router-dom";
import { useAuth } from "../auth/AuthContext";
import { Button } from "../components/Button";
import { ThemeToggle } from "../components/ThemeToggle";
import { MobileNav } from "./MobileNav";
import styles from "./Header.module.css";

export function Header() {
  const { status, user, logout } = useAuth();

  return (
    <header className={styles.header}>
      <div className={styles.inner}>
        <div className={styles.left}>
          <Link to="/" className={styles.wordmark}>
            OriginTrace
          </Link>
          <nav className={styles.nav} aria-label="Primary">
            <NavLink to="/" end className={styles.navLink}>
              Verify
            </NavLink>
            <NavLink to="/register" className={styles.navLink}>
              Register
            </NavLink>
            <NavLink to="/records" className={styles.navLink}>
              My records
            </NavLink>
          </nav>
        </div>

        <div className={styles.right}>
          <ThemeToggle />
          <div className={styles.authLinks}>
            {status === "authenticated" && user ? (
              <>
                <NavLink to="/account" className={styles.navLink}>
                  Account
                </NavLink>
                <span className={styles.email} title={user.email}>
                  {user.email}
                </span>
                <Button
                  variant="secondary"
                  onClick={() => void logout()}
                >
                  Log out
                </Button>
              </>
            ) : (
              <>
                <NavLink to="/login" className={styles.navLink}>
                  Log in
                </NavLink>
                <Button as="link" to="/signup" variant="primary">
                  Sign up
                </Button>
              </>
            )}
          </div>
          <MobileNav />
        </div>
      </div>
    </header>
  );
}
