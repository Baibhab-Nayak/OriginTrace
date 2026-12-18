export interface StoredSession {
  token: string;
  expiresAt: string;
}

const SESSION_KEY = "origintrace-session";

export function getStoredSession(): StoredSession | null {
  try {
    const raw = window.sessionStorage.getItem(SESSION_KEY);
    if (!raw) {
      return null;
    }
    const parsed: unknown = JSON.parse(raw);
    if (
      typeof parsed === "object" &&
      parsed !== null &&
      "token" in parsed &&
      "expiresAt" in parsed &&
      typeof (parsed as { token: unknown }).token === "string" &&
      typeof (parsed as { expiresAt: unknown }).expiresAt === "string" &&
      (parsed as { token: string }).token.length > 0 &&
      (parsed as { expiresAt: string }).expiresAt.length > 0
    ) {
      return {
        token: (parsed as { token: string }).token,
        expiresAt: (parsed as { expiresAt: string }).expiresAt,
      };
    }
  } catch {
    // Ignore storage or JSON errors.
  }
  return null;
}

export function setStoredSession(session: StoredSession): void {
  try {
    window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  } catch {
    // Ignore storage errors.
  }
}

export function clearStoredSession(): void {
  try {
    window.sessionStorage.removeItem(SESSION_KEY);
  } catch {
    // Ignore storage errors.
  }
}
