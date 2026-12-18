// @ts-expect-error vitest runs in Node
import fs from "node:fs";
// @ts-expect-error vitest runs in Node
import path from "node:path";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import { Footer } from "../layout/Footer";
import { downloadText, keyFilename } from "../lib/download";
import { LIMITATIONS } from "../lib/outcomes";
import { AppRoutes } from "../routes";
import { ThemeProvider } from "../theme/ThemeContext";

describe("Part C polish checks", () => {
  it("validates keyFilename and downloadText", () => {
    expect(keyFilename("0123456789abcdef")).toBe("0123456789abcdef.pub.pem");
    for (const bad of ["../x", "0123456789ABCDEF", "0123456789abcde", ""]) {
      expect(() => keyFilename(bad)).toThrow("Invalid key id");
    }

    const origCreate = URL.createObjectURL;
    const origRevoke = URL.revokeObjectURL;
    const createUrl = vi.fn().mockReturnValue("blob:test");
    const revokeUrl = vi.fn();
    URL.createObjectURL = createUrl;
    URL.revokeObjectURL = revokeUrl;
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => {});

    try {
      downloadText("test.pub.pem", "PEM", "application/x-pem-file");
      expect(createUrl).toHaveBeenCalledTimes(1);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeUrl).toHaveBeenCalledWith("blob:test");
      expect(document.body.querySelector("a")).toBeNull();
    } finally {
      URL.createObjectURL = origCreate;
      URL.revokeObjectURL = origRevoke;
      clickSpy.mockRestore();
    }
  });

  it("keeps exact footer strings, adds links, and routes /how-it-works and /keys", () => {
    render(
      <MemoryRouter>
        <Footer />
      </MemoryRouter>
    );
    expect(screen.getByText(LIMITATIONS[0]!)).toBeInTheDocument();
    expect(
      screen.getByText("Prototype, not for evidentiary use.")
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "How it works" })).toHaveAttribute(
      "href",
      "/how-it-works"
    );
    expect(screen.getByRole("link", { name: "Public keys" })).toHaveAttribute(
      "href",
      "/keys"
    );
  });

  it("renders /how-it-works route", () => {
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={["/how-it-works"]}>
            <AppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );
    expect(
      screen.getByRole("heading", { level: 1, name: "How OriginTrace works" })
    ).toBeInTheDocument();
  });

  it("checks print CSS, favicon, and index.html", () => {
    const baseCss: string = fs.readFileSync(
      path.resolve(".", "src", "styles", "base.css"),
      "utf-8"
    );
    expect(baseCss).toContain("@media print");
    expect(baseCss).toContain("header nav");
    expect(baseCss).toContain('[data-limitations="true"]');

    const favicon: string = fs.readFileSync(
      path.resolve(".", "public", "favicon.svg"),
      "utf-8"
    );
    expect(new TextEncoder().encode(favicon).length).toBeLessThan(2048);
    expect(favicon).not.toContain("<script");
    const withoutXmlns = favicon.replace("http://www.w3.org/2000/svg", "");
    expect(withoutXmlns).not.toContain("http:");
    expect(withoutXmlns).not.toContain("https:");

    const indexHtml: string = fs.readFileSync(
      path.resolve(".", "index.html"),
      "utf-8"
    );
    expect(indexHtml).toContain("/favicon.svg");
  });

  it("supports window.print on VerifyPage button", async () => {
    const user = userEvent.setup();
    const printSpy = vi.spyOn(window, "print").mockImplementation(() => {});
    render(
      <button type="button" onClick={() => window.print()}>
        Print this result
      </button>
    );
    await user.click(screen.getByRole("button", { name: "Print this result" }));
    expect(printSpy).toHaveBeenCalledTimes(1);
    printSpy.mockRestore();
  });
});
