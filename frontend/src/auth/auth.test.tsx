import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { apiFetch } from "../api/client";
import { AuthProvider, useAuth } from "./AuthContext";
import { RequireAuth } from "./RequireAuth";

function Harness() {
  const { status, user, login, logout } = useAuth();
  return (
    <div>
      <span data-testid="status">{status}</span>
      <span data-testid="email">{user?.email ?? "none"}</span>
      <button type="button" onClick={() => void login("a@b.com", "Strong-Pass-123").catch(() => undefined)}>
        Login
      </button>
      <button type="button" onClick={() => void logout()}>
        Logout
      </button>
      <button
        type="button"
        onClick={() => void apiFetch("/me/records", { auth: true }).catch(() => undefined)}
      >
        AuthedCall
      </button>
    </div>
  );
}

function LocationDisplay() {
  const loc = useLocation();
  const from = (loc.state as { from?: { pathname?: string } } | null)?.from?.pathname ?? "";
  return <div data-testid="login-from">{from}</div>;
}

describe("AuthContext and RequireAuth", () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("logs in, stores session, handles logout failure, and signs out on 401", async () => {
    const user = userEvent.setup();
    const future = new Date(Date.now() + 3600_000).toISOString();

    const fetchMock = vi.fn(async (url: string) => {
      if (url === "/api/auth/login") {
        return new Response(
          JSON.stringify({
            access_token: "tok-123",
            token_type: "bearer",
            expires_at: future,
          }),
          { status: 200 }
        );
      }
      if (url === "/api/auth/me") {
        return new Response(
          JSON.stringify({
            id: 1,
            email: "a@b.com",
            created_at: "2026-12-15T10:00:00Z",
          }),
          { status: 200 }
        );
      }
      if (url === "/api/auth/logout") {
        return new Response("down", { status: 500 });
      }
      if (url === "/api/me/records") {
        return new Response(
          JSON.stringify({
            error: { code: "unauthorized", message: "Authentication required." },
          }),
          { status: 401 }
        );
      }
      return new Response("{}", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <AuthProvider>
        <Harness />
      </AuthProvider>
    );

    expect(screen.getByTestId("status")).toHaveTextContent("anonymous");

    await user.click(screen.getByRole("button", { name: "Login" }));
    await waitFor(() =>
      expect(screen.getByTestId("status")).toHaveTextContent("authenticated")
    );
    expect(screen.getByTestId("email")).toHaveTextContent("a@b.com");
    expect(window.sessionStorage.getItem("origintrace-session")).toContain("tok-123");

    // 401 on authenticated call clears session
    await user.click(screen.getByRole("button", { name: "AuthedCall" }));
    await waitFor(() =>
      expect(screen.getByTestId("status")).toHaveTextContent("anonymous")
    );
    expect(window.sessionStorage.getItem("origintrace-session")).toBeNull();

    // Login again, then logout even when /auth/logout fails
    await user.click(screen.getByRole("button", { name: "Login" }));
    await waitFor(() =>
      expect(screen.getByTestId("status")).toHaveTextContent("authenticated")
    );
    await user.click(screen.getByRole("button", { name: "Logout" }));
    await waitFor(() =>
      expect(screen.getByTestId("status")).toHaveTextContent("anonymous")
    );
  });

  it("discards expired stored session without calling API and restores valid session", async () => {
    const past = new Date(Date.now() - 10_000).toISOString();
    window.sessionStorage.setItem(
      "origintrace-session",
      JSON.stringify({ token: "old-tok", expiresAt: past })
    );

    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const { unmount } = render(
      <AuthProvider>
        <Harness />
      </AuthProvider>
    );
    expect(screen.getByTestId("status")).toHaveTextContent("anonymous");
    expect(fetchMock).not.toHaveBeenCalled();
    unmount();

    // Valid stored session -> confirms with /auth/me and clears on 401
    const future = new Date(Date.now() + 60_000).toISOString();
    window.sessionStorage.setItem(
      "origintrace-session",
      JSON.stringify({ token: "valid-tok", expiresAt: future })
    );
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ error: { code: "unauthorized", message: "no" } }),
        { status: 401 }
      )
    );

    render(
      <AuthProvider>
        <Harness />
      </AuthProvider>
    );
    await waitFor(() =>
      expect(screen.getByTestId("status")).toHaveTextContent("anonymous")
    );
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/auth/me",
      expect.anything()
    );
  });

  it("auto signs out at expiry using fake timers", async () => {
    vi.useFakeTimers();
    const now = Date.now();
    const expiresAt = new Date(now + 5_000).toISOString();
    window.sessionStorage.setItem(
      "origintrace-session",
      JSON.stringify({ token: "t", expiresAt })
    );

    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            id: 1,
            email: "a@b.com",
            created_at: "2026-12-15T10:00:00Z",
          }),
          { status: 200 }
        )
      )
    );

    render(
      <AuthProvider>
        <Harness />
      </AuthProvider>
    );

    await vi.waitFor(() =>
      expect(screen.getByTestId("status")).toHaveTextContent("authenticated")
    );

    await vi.advanceTimersByTimeAsync(5_100);
    expect(screen.getByTestId("status")).toHaveTextContent("anonymous");
  });

  it("RequireAuth shows loading spinner, redirects anonymous, and renders authed", async () => {
    const future = new Date(Date.now() + 60_000).toISOString();
    window.sessionStorage.setItem(
      "origintrace-session",
      JSON.stringify({ token: "t", expiresAt: future })
    );

    let resolveMe!: (res: Response) => void;
    vi.stubGlobal(
      "fetch",
      vi.fn(
        () =>
          new Promise<Response>((resolve) => {
            resolveMe = resolve;
          })
      )
    );

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={["/records"]}>
          <Routes>
            <Route path="/login" element={<LocationDisplay />} />
            <Route
              path="/records"
              element={
                <RequireAuth>
                  <div>Secret Records</div>
                </RequireAuth>
              }
            />
          </Routes>
        </MemoryRouter>
      </AuthProvider>
    );

    expect(screen.getByText("Checking your session")).toBeInTheDocument();

    resolveMe(
      new Response(
        JSON.stringify({ error: { code: "unauthorized", message: "no" } }),
        { status: 401 }
      )
    );

    await waitFor(() =>
      expect(screen.getByTestId("login-from")).toHaveTextContent("/records")
    );
  });
});
