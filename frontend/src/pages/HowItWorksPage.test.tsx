// @ts-expect-error vitest runs in Node
import fs from "node:fs";
// @ts-expect-error vitest runs in Node
import path from "node:path";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { LIMITATIONS } from "../lib/outcomes";
import { HowItWorksPage } from "./HowItWorksPage";

describe("HowItWorksPage", () => {
  it("renders required headings, outcomes, limitations, and real independent command", () => {
    render(
      <MemoryRouter>
        <HowItWorksPage />
      </MemoryRouter>
    );

    expect(
      screen.getByRole("heading", { level: 1, name: "How OriginTrace works" })
    ).toBeInTheDocument();

    for (const h2 of [
      "The short version",
      "What a match means",
      "What OriginTrace cannot tell you",
      "Your files and privacy",
      "Check it yourself",
    ]) {
      expect(
        screen.getByRole("heading", { level: 2, name: h2 })
      ).toBeInTheDocument();
    }

    expect(screen.getByText("Exact match found")).toBeInTheDocument();
    expect(screen.getByText("No exact match")).toBeInTheDocument();
    expect(screen.getByText("Insufficient provenance")).toBeInTheDocument();

    for (const lim of LIMITATIONS) {
      expect(screen.getByText(lim)).toBeInTheDocument();
    }

    const scriptPath = path.resolve(
      ".",
      "..",
      "docs",
      "examples",
      "verify_independent.py"
    );
    const scriptText: string = fs.readFileSync(scriptPath, "utf-8");
    const imgIdx = scriptText.indexOf('add_argument("image"');
    const recIdx = scriptText.indexOf('add_argument("record"');
    const keyIdx = scriptText.indexOf('add_argument("public_key"');
    expect(imgIdx).toBeGreaterThan(-1);
    expect(recIdx).toBeGreaterThan(imgIdx);
    expect(keyIdx).toBeGreaterThan(recIdx);

    expect(
      screen.getByText(
        "python docs/examples/verify_independent.py IMAGE RECORD KEY.pub.pem"
      )
    ).toBeInTheDocument();
  });

  it("has no axe violations in light and dark themes", async () => {
    for (const theme of ["light", "dark"] as const) {
      document.documentElement.setAttribute("data-theme", theme);
      const { container, unmount } = render(
        <MemoryRouter>
          <HowItWorksPage />
        </MemoryRouter>
      );
      const results = await axe(container, {
        rules: { "color-contrast": { enabled: false } },
      });
      expect(results.violations).toEqual([]);
      unmount();
    }
  });
});
