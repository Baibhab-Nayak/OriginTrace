import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { setAuthTokenGetter, setUnauthorizedHandler } from "../api/client";
import * as endpoints from "../api/endpoints";
import type { UserResponse } from "../api/types";
import {
  clearStoredSession,
  getStoredSession,
  setStoredSession,
} from "./storage";

export type AuthStatus = "loading" | "anonymous" | "authenticated";

interface AuthContextValue {
  status: AuthStatus;
  user: UserResponse | null;
  login: (email: string, password: string) => Promise<void>;
  signup: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  logoutAll: () => Promise<void>;
}

const MAX_TIMEOUT_MS = 2_147_483_647;

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

function isExpired(expiresAt: string): boolean {
  const ms = Date.parse(expiresAt);
  if (Number.isNaN(ms)) {
    return true;
  }
  return ms <= Date.now();
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>(() => {
    const existing = getStoredSession();
    if (existing && !isExpired(existing.expiresAt)) {
      return "loading";
    }
    return "anonymous";
  });
  const [user, setUser] = useState<UserResponse | null>(null);
  const [expiresAt, setExpiresAt] = useState<string | null>(() => {
    const existing = getStoredSession();
    return existing && !isExpired(existing.expiresAt) ? existing.expiresAt : null;
  });

  const tokenRef = useRef<string | null>(
    (() => {
      const existing = getStoredSession();
      return existing && !isExpired(existing.expiresAt) ? existing.token : null;
    })()
  );

  const clearAuth = useCallback(() => {
    tokenRef.current = null;
    clearStoredSession();
    setUser(null);
    setExpiresAt(null);
    setStatus("anonymous");
  }, []);

  useEffect(() => {
    setAuthTokenGetter(() => tokenRef.current);
    setUnauthorizedHandler(() => {
      clearAuth();
    });
    return () => {
      setUnauthorizedHandler(null);
    };
  }, [clearAuth]);

  useEffect(() => {
    const stored = getStoredSession();
    if (!stored || isExpired(stored.expiresAt)) {
      if (stored) {
        clearStoredSession();
      }
      tokenRef.current = null;
      setUser(null);
      setExpiresAt(null);
      setStatus("anonymous");
      return;
    }

    tokenRef.current = stored.token;
    const controller = new AbortController();
    endpoints
      .me(controller.signal)
      .then((meUser) => {
        setUser(meUser);
        setExpiresAt(stored.expiresAt);
        setStatus("authenticated");
      })
      .catch((err) => {
        if (err instanceof Error && err.name === "AbortError") {
          return;
        }
        clearAuth();
      });

    return () => {
      controller.abort();
    };
  }, [clearAuth]);

  useEffect(() => {
    if (status !== "authenticated" || !expiresAt) {
      return;
    }

    let timerId: number | undefined;
    const schedule = () => {
      const remaining = Date.parse(expiresAt) - Date.now();
      if (Number.isNaN(remaining) || remaining <= 0) {
        clearAuth();
        return;
      }
      const delay = Math.min(remaining, MAX_TIMEOUT_MS);
      timerId = window.setTimeout(() => {
        if (Date.parse(expiresAt) <= Date.now()) {
          clearAuth();
        } else {
          schedule();
        }
      }, delay);
    };

    schedule();
    return () => {
      if (timerId !== undefined) {
        window.clearTimeout(timerId);
      }
    };
  }, [status, expiresAt, clearAuth]);

  const login = useCallback(async (email: string, password: string) => {
    const tok = await endpoints.login(email, password);
    tokenRef.current = tok.access_token;
    setStoredSession({ token: tok.access_token, expiresAt: tok.expires_at });
    const meUser = await endpoints.me();
    setUser(meUser);
    setExpiresAt(tok.expires_at);
    setStatus("authenticated");
  }, []);

  const signup = useCallback(
    async (email: string, password: string) => {
      await endpoints.register(email, password);
      await login(email, password);
    },
    [login]
  );

  const logout = useCallback(async () => {
    try {
      if (tokenRef.current) {
        await endpoints.logout();
      }
    } catch {
      // Always clear local session even if logout request fails.
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  const logoutAll = useCallback(async () => {
    try {
      if (tokenRef.current) {
        await endpoints.logoutAll();
      }
    } catch {
      // Always clear local session even if logout-all request fails.
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  const value = useMemo(
    () => ({ status, user, login, signup, logout, logoutAll }),
    [status, user, login, signup, logout, logoutAll]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return ctx;
}
