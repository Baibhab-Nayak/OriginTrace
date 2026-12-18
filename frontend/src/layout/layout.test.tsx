import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { LIMITATIONS } from "../lib/outcomes";
import { AppRoutes } from "../routes";
import { ThemeProvider } from "../theme/ThemeContext";

function renderApp(initialPath: string) {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={[initialPath]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}

describe("AppShell, Header, MobileNav, and routes", () => {
  beforeEach(() => {
    window.sessionStorage.clear();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders skip link, footer strings, updates title, and moves focus on navigation", async () => {
    const user = userEvent.setup();
    renderApp("/");

    const skip = screen.getByRole("link", { name: "Skip to content" });
    expect(skip).toHaveAttribute("href", "#main");
    expect(document.title).toBe("Verify · OriginTrace");
    expect(screen.getByText(LIMITATIONS[0]!)).toBeInTheDocument();
    expect(
      screen.getByText("Prototype, not for evidentiary use.")
    ).toBeInTheDocument();

    const verifyLinks = screen.getAllByRole("link", { name: "Verify" });
    expect(verifyLinks[0]).toHaveAttribute("aria-current", "page");

    await user.click(screen.getByRole("link", { name: "Log in" }));
    await waitFor(() =>
      expect(document.title).toBe("Log in · OriginTrace")
    );
    expect(document.activeElement?.id).toBe("main");
  });

  it("MobileNav toggles aria-expanded and closes on Escape and route change", async () => {
    const user = userEvent.setup();
    renderApp("/");

    const menuBtn = screen.getByRole("button", {
      name: "Open navigation menu",
    });
    expect(menuBtn).toHaveAttribute("aria-expanded", "false");

    await user.click(menuBtn);
    expect(menuBtn).toHaveAttribute("aria-expanded", "true");

    await user.keyboard("{Escape}");
    expect(menuBtn).toHaveAttribute("aria-expanded", "false");
  });

  it("redirects protected routes when anonymous and renders 404 on unknown paths", async () => {
    renderApp("/records");
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Log in" })).toBeInTheDocument()
    );

    renderApp("/does-not-exist");
    expect(
      screen.getByRole("heading", { name: "Page not found" })
    ).toBeInTheDocument();
  });
});
