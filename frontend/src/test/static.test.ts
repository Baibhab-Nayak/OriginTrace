import { describe, expect, it } from "vitest";

const EMOJI_RE = /\p{Extended_Pictographic}/u;
const HEX_COLOR_RE = /#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b/;
const CLICKABLE_NON_INTERACTIVE_RE = /<(?:div|span|li)\b[^>]*\bonClick\s*=/;

const SOURCE_FILES = import.meta.glob<string>(
  ["/src/**/*.ts", "/src/**/*.tsx", "/src/**/*.css"],
  {
    query: "?raw",
    eager: true,
    import: "default",
  }
);

describe("static design and security hygiene", () => {
  it("enforces design, security, storage, and accessibility rules across src/", () => {
    const entries = Object.entries(SOURCE_FILES);
    expect(entries.length).toBeGreaterThan(10);

    for (const [filePath, text] of entries) {
      if (typeof text !== "string") continue;
      const isTest = /\.(test|spec)\.(ts|tsx)$/.test(filePath);
      const isThemeContext = filePath.endsWith("ThemeContext.tsx");
      const isAuthStorage = filePath.endsWith("/auth/storage.ts");
      const isTokensCss = filePath.endsWith("/styles/tokens.css");

      expect(EMOJI_RE.test(text), `Emoji found in ${filePath}`).toBe(false);

      if (!isTest) {
        for (const banned of [
          "backdrop-filter",
          "console.log",
          "gradient(",
          "dangerouslySetInnerHTML",
          "innerHTML",
          "eval(",
          "new Function",
        ]) {
          expect(text, `${banned} found in ${filePath}`).not.toContain(banned);
        }

        if (/\.(tsx|css)$/.test(filePath)) {
          expect(text, `http:// found in ${filePath}`).not.toContain("http://");
          expect(text, `https:// found in ${filePath}`).not.toContain(
            "https://"
          );
        }

        if (!isThemeContext) {
          expect(text, `localStorage found in ${filePath}`).not.toContain(
            "localStorage"
          );
        }

        if (!isAuthStorage) {
          expect(text, `sessionStorage found in ${filePath}`).not.toContain(
            "sessionStorage"
          );
        }

        if (!isTokensCss) {
          expect(
            HEX_COLOR_RE.test(text),
            `Hex color literal found in ${filePath}`
          ).toBe(false);
        }

        if (filePath.endsWith(".tsx")) {
          expect(
            CLICKABLE_NON_INTERACTIVE_RE.test(text),
            `Clickable div/span/li found in ${filePath}`
          ).toBe(false);
        }
      }
    }
  });
});
