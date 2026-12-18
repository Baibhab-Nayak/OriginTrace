import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { ErrorBoundary } from "./ErrorBoundary";

function Boom(): null {
  throw new Error("SECRET_INTERNAL_STACK_DETAIL");
}

function Harness() {
  const location = useLocation();
  return (
    <ErrorBoundary key={location.pathname}>
      <Routes>
        <Route path="/boom" element={<Boom />} />
        <Route path="/" element={<h1>Safe home</h1>} />
      </Routes>
    </ErrorBoundary>
  );
}

describe("ErrorBoundary", () => {
  it("renders safe alert fallback, resets on navigation, and has no axe violations", async () => {
    const user = userEvent.setup();
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const { container } = render(
      <MemoryRouter initialEntries={["/boom"]}>
        <Harness />
      </MemoryRouter>
    );

    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("This page could not be displayed");
    expect(alert.textContent).not.toContain("SECRET_INTERNAL_STACK_DETAIL");
    expect(logSpy).not.toHaveBeenCalled();

    for (const theme of ["light", "dark"] as const) {
      document.documentElement.setAttribute("data-theme", theme);
      const results = await axe(container, {
        rules: { "color-contrast": { enabled: false } },
      });
      expect(results.violations).toEqual([]);
    }

    await user.click(screen.getByRole("link", { name: "Go to Verify" }));
    expect(
      screen.getByRole("heading", { level: 1, name: "Safe home" })
    ).toBeInTheDocument();

    errSpy.mockRestore();
    logSpy.mockRestore();
  });
});
