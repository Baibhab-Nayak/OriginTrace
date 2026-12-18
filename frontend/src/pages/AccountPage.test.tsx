import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import { AuthProvider } from "../auth/AuthContext";
import { AccountPage } from "./AccountPage";

vi.mock("../api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/endpoints")>();
  return {
    ...actual,
    me: vi.fn(),
    changePassword: vi.fn(),
    logoutAll: vi.fn(),
  };
});

describe("AccountPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.sessionStorage.clear();
    window.sessionStorage.setItem(
      "origintrace-session",
      JSON.stringify({
        token: "tok-1",
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      })
    );
    vi.mocked(endpoints.me).mockResolvedValue({
      id: 1,
      email: "user@example.com",
      created_at: "2026-12-14T10:30:00Z",
    });
  });

  it("validates, maps 403/422 errors, succeeds, and logs out everywhere", async () => {
    const user = userEvent.setup();
    const changeMock = vi.mocked(endpoints.changePassword);
    const logoutAllMock = vi.mocked(endpoints.logoutAll);

    const { container } = render(
      <AuthProvider>
        <MemoryRouter>
          <AccountPage />
        </MemoryRouter>
      </AuthProvider>
    );

    expect(await screen.findByText(/user@example\.com/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Update password" }));
    expect(screen.getByText("Enter your current password.")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Current password"), "WrongPassword-123!");
    await user.type(screen.getByLabelText("New password"), "NewPassword-456!");
    await user.type(screen.getByLabelText("Confirm new password"), "NewPassword-456!");

    changeMock.mockRejectedValueOnce(
      new ApiError(403, "invalid_credentials", "Current password is incorrect.")
    );
    await user.click(screen.getByRole("button", { name: "Update password" }));
    expect(
      await screen.findByText("Current password is incorrect.")
    ).toBeInTheDocument();

    changeMock.mockRejectedValueOnce(
      new ApiError(422, "validation_error", "The request was invalid.", [
        { field: "body.new_password", problem: "New password is too weak." },
      ])
    );
    await user.click(screen.getByRole("button", { name: "Update password" }));
    expect(
      await screen.findByText("New password is too weak.")
    ).toBeInTheDocument();

    changeMock.mockResolvedValueOnce(undefined);
    await user.click(screen.getByRole("button", { name: "Update password" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Password updated."
    );

    for (const theme of ["light", "dark"] as const) {
      document.documentElement.setAttribute("data-theme", theme);
      const results = await axe(container, {
        rules: { "color-contrast": { enabled: false } },
      });
      expect(results.violations).toEqual([]);
    }

    logoutAllMock.mockRejectedValueOnce(new Error("network"));
    await user.click(
      screen.getByRole("button", { name: "Log out everywhere" })
    );
    await user.click(
      screen.getByRole("button", { name: "Confirm log out everywhere" })
    );
    expect(logoutAllMock).toHaveBeenCalledTimes(1);
    expect(window.sessionStorage.getItem("origintrace-session")).toBeNull();
  });
});
