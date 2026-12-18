// @vitest-environment node
import { describe, expect, it } from "vitest";
import { contrastRatio } from "../lib/contrast";

const fsName = "node:fs";
const { readFileSync } = (await import(fsName)) as {
  readFileSync: (path: URL, enc: string) => string;
};

function parseBlock(css: string, selectorRegex: RegExp): Record<string, string> {
  const match = selectorRegex.exec(css);
  if (!match?.[1]) {
    throw new Error(`Could not find block matching ${selectorRegex}`);
  }
  const tokens: Record<string, string> = {};
  const propRe = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let propMatch: RegExpExecArray | null;
  while ((propMatch = propRe.exec(match[1])) !== null) {
    const name = propMatch[1];
    const value = propMatch[2];
    if (name && value) {
      tokens[name] = value.trim();
    }
  }
  return tokens;
}

const REQUIRED_COLOR_TOKENS = [
  "--bg",
  "--surface",
  "--surface-sunken",
  "--border",
  "--text",
  "--text-muted",
  "--accent",
  "--accent-hover",
  "--accent-contrast",
  "--focus",
  "--match-fg",
  "--match-bg",
  "--match-border",
  "--neutral-fg",
  "--neutral-bg",
  "--neutral-border",
  "--caution-fg",
  "--caution-bg",
  "--caution-border",
  "--danger-fg",
  "--danger-bg",
  "--danger-border",
];

describe("design tokens and WCAG AA contrast", () => {
  const css = readFileSync(new URL("./tokens.css", import.meta.url), "utf-8");
  const light = parseBlock(css, /:root\s*\{([\s\S]*?)\}/);
  const dark = parseBlock(css, /\[data-theme="dark"\]\s*\{([\s\S]*?)\}/);

  it("defines every required token in both light and dark blocks", () => {
    for (const token of REQUIRED_COLOR_TOKENS) {
      expect(light[token]).toBeDefined();
      expect(dark[token]).toBeDefined();
    }
  });

  it("meets >= 4.5:1 WCAG AA contrast for all pairs in both themes", () => {
    for (const theme of [light, dark]) {
      const pairs: Array<[string, string]> = [
        ["--text", "--bg"],
        ["--text", "--surface"],
        ["--text-muted", "--bg"],
        ["--text-muted", "--surface"],
        ["--accent-contrast", "--accent"],
        ["--match-fg", "--match-bg"],
        ["--neutral-fg", "--neutral-bg"],
        ["--caution-fg", "--caution-bg"],
        ["--danger-fg", "--danger-bg"],
      ];
      for (const [fg, bg] of pairs) {
        const fgHex = theme[fg];
        const bgHex = theme[bg];
        expect(fgHex).toBeDefined();
        expect(bgHex).toBeDefined();
        expect(contrastRatio(fgHex!, bgHex!)).toBeGreaterThanOrEqual(4.5);
      }
    }
  });
});
