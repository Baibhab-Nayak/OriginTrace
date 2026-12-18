import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { AuthProvider } from "../auth/AuthContext";
import { AppShell } from "../layout/AppShell";
import { DesignPreviewPage } from "../pages/DesignPreviewPage";
import { LoginPage } from "../pages/LoginPage";
import { NotFoundPage } from "../pages/NotFoundPage";
import { RecordsPage } from "../pages/RecordsPage";
import { RegisterPage } from "../pages/RegisterPage";
import { SignupPage } from "../pages/SignupPage";
import { VerifyPage } from "../pages/VerifyPage";
import { ThemeProvider } from "../theme/ThemeContext";

const PAGES = [
  { name: "LoginPage", element: <LoginPage /> },
  { name: "SignupPage", element: <SignupPage /> },
  { name: "VerifyPage", element: <VerifyPage /> },
  { name: "RegisterPage", element: <RegisterPage /> },
  { name: "RecordsPage", element: <RecordsPage /> },
  { name: "NotFoundPage", element: <NotFoundPage /> },
  { name: "DesignPreviewPage", element: <DesignPreviewPage /> },
];

describe("accessibility (vitest-axe)", () => {
  afterEach(() => {
    document.documentElement.removeAttribute("data-theme");
  });

  for (const theme of ["light", "dark"] as const) {
    for (const page of PAGES) {
      it(`${page.name} has no axe violations in ${theme} theme`, async () => {
        document.documentElement.setAttribute("data-theme", theme);
        const { container } = render(
          <ThemeProvider>
            <AuthProvider>
              <MemoryRouter>
                <AppShell>{page.element}</AppShell>
              </MemoryRouter>
            </AuthProvider>
          </ThemeProvider>
        );
        const results = await axe(container, {
          rules: { "color-contrast": { enabled: false } },
        });
        expect(results.violations).toEqual([]);
      });
    }
  }
});
