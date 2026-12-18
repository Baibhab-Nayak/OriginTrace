import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { LoginPage } from "./LoginPage";
import { SignupPage } from "./SignupPage";

function renderWithRouter(initialPath: string) {
  return render(
    <AuthProvider>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/signup" element={<SignupPage />} />
          <Route path="/records" element={<h1>My records</h1>} />
        </Routes>
      </MemoryRouter>
    </AuthProvider>
  );
}

describe("LoginPage and SignupPage", () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("validates client-side, maps 401/network errors, and redirects on login", async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: {
              code: "invalid_credentials",
              message: "Incorrect email or password.",
            },
          }),
          { status: 401 }
        )
      )
      .mockRejectedValueOnce(new TypeError("Network down"))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: "tok",
            token_type: "bearer",
            expires_at: new Date(Date.now() + 3600_000).toISOString(),
          }),
          { status: 200 }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            id: 1,
            email: "a@b.com",
            created_at: "2026-12-15T10:00:00Z",
          }),
          { status: 200 }
        )
      );
    vi.stubGlobal("fetch", fetchMock);

    renderWithRouter("/login");
    await user.click(screen.getByRole("button", { name: "Log in" }));
    expect(screen.getByText("Enter a valid email address.")).toBeInTheDocument();

    await user.type(screen.getByLabelText(/^Email/), "a@b.com");
    await user.type(screen.getByLabelText(/^Password/), "Wrong-Pass-123");
    await user.click(screen.getByRole("button", { name: "Log in" }));

    await waitFor(() =>
      expect(screen.getByText("Incorrect email or password.")).toBeInTheDocument()
    );
    expect(document.body.textContent).not.toContain("Wrong-Pass-123");

    await user.click(screen.getByRole("button", { name: "Log in" }));
    await waitFor(() =>
      expect(
        screen.getByText(
          "Could not reach the server. Check your connection and try again."
        )
      ).toBeInTheDocument()
    );

    await user.click(screen.getByRole("button", { name: "Log in" }));
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "My records" })).toBeInTheDocument()
    );
  });

  it("validates matching passwords and maps 409/422 on SignupPage", async () => {
    const user = userEvent.setup();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: {
              code: "conflict",
              message: "An account with this email already exists.",
            },
          }),
          { status: 409 }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: {
              code: "validation_error",
              message: "The request was invalid.",
              fields: [{ field: "body.email", problem: "Invalid email" }],
            },
          }),
          { status: 422 }
        )
      );
    vi.stubGlobal("fetch", fetchMock);

    renderWithRouter("/signup");
    await user.type(screen.getByLabelText(/^Email/), "a@b.com");
    await user.type(screen.getByLabelText(/^Password/), "Strong-Pass-123");
    await user.type(screen.getByLabelText(/^Confirm password/), "Mismatch-123");
    await user.click(screen.getByRole("button", { name: "Create account" }));

    expect(screen.getByText("Passwords must match.")).toBeInTheDocument();

    await user.clear(screen.getByLabelText(/^Confirm password/));
    await user.type(screen.getByLabelText(/^Confirm password/), "Strong-Pass-123");
    await user.click(screen.getByRole("button", { name: "Create account" }));

    await waitFor(() =>
      expect(
        screen.getByText("An account with this email already exists.")
      ).toBeInTheDocument()
    );

    await user.click(screen.getByRole("button", { name: "Create account" }));
    await waitFor(() =>
      expect(screen.getByText("Invalid email")).toBeInTheDocument()
    );
  });
});
