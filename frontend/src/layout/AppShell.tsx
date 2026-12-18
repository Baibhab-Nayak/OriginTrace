import { useEffect, useRef, type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { OfflineBanner } from "../components/OfflineBanner";
import { VisuallyHidden } from "../components/VisuallyHidden";
import { Footer } from "./Footer";
import { Header } from "./Header";
import styles from "./AppShell.module.css";

function pageTitleForPath(pathname: string): string {
  if (pathname === "/") return "Verify";
  if (pathname === "/how-it-works") return "How it works";
  if (pathname === "/keys") return "Public keys";
  if (pathname === "/login") return "Log in";
  if (pathname === "/signup") return "Sign up";
  if (pathname === "/register") return "Register";
  if (pathname === "/records") return "My records";
  if (pathname.startsWith("/records/")) return "Record details";
  if (pathname === "/design") return "Design preview";
  return "Page not found";
}

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const mainRef = useRef<HTMLElement>(null);
  const isFirstRender = useRef(true);

  const pageTitle = pageTitleForPath(location.pathname);
  const fullTitle = `${pageTitle} · OriginTrace`;

  useEffect(() => {
    document.title = fullTitle;
    if (isFirstRender.current) {
      isFirstRender.current = false;
      return;
    }
    mainRef.current?.focus();
  }, [fullTitle, location.pathname]);

  return (
    <div className={styles.shell}>
      <a href="#main" className={styles.skip}>
        Skip to content
      </a>
      <Header />
      <OfflineBanner />
      <main id="main" ref={mainRef} tabIndex={-1} className={styles.main}>
        {children}
      </main>
      <Footer />
      <VisuallyHidden aria-live="polite">{fullTitle}</VisuallyHidden>
    </div>
  );
}
