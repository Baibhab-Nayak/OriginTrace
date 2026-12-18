import { describe, expect, it } from "vitest";
import { contrastRatio } from "./contrast";
import { formatBytes, formatTimestamp, shortHash } from "./format";
import { describeOutcome, LIMITATIONS } from "./outcomes";

describe("contrastRatio", () => {
  it("computes known WCAG ratios", () => {
    expect(contrastRatio("#000000", "#FFFFFF")).toBeCloseTo(21, 5);
    expect(contrastRatio("#123456", "#123456")).toBeCloseTo(1, 5);
  });
});

describe("format utilities", () => {
  it("formats bytes cleanly", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(2 * 1024 * 1024)).toBe("2.0 MB");
  });

  it("formats strict UTC timestamps and leaves invalid strings unchanged", () => {
    expect(formatTimestamp("2026-12-14T10:30:00Z")).toBe(
      "14 Dec 2026, 10:30 UTC"
    );
    expect(formatTimestamp("not-a-timestamp")).toBe("not-a-timestamp");
    expect(formatTimestamp("2026-12-14T10:30:00.123Z")).toBe(
      "2026-12-14T10:30:00.123Z"
    );
  });

  it("truncates long hashes and keeps short strings intact", () => {
    expect(shortHash("0123456789abcdef")).toBe("0123456789abcdef");
    expect(
      shortHash(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
      )
    ).toBe("ba7816bf…f20015ad");
  });
});

describe("outcomes and LIMITATIONS", () => {
  it("returns exact labels, doesNotProve phrases, and three limitations", () => {
    const exact = describeOutcome("exact_match");
    expect(exact.label).toBe("Exact match found");
    expect(exact.tone).toBe("match");
    expect(exact.doesNotProve.join(" ")).toContain(
      "does not confirm the content is true or authentic"
    );

    const noMatch = describeOutcome("no_match");
    expect(noMatch.label).toBe("No exact match");
    expect(noMatch.tone).toBe("neutral");
    expect(noMatch.doesNotProve.join(" ")).toContain(
      "does not mean the file is fake"
    );

    const insuff = describeOutcome("insufficient_provenance");
    expect(insuff.label).toBe("Insufficient provenance");
    expect(insuff.tone).toBe("caution");
    expect(insuff.doesNotProve.join(" ")).toContain(
      "does not mean the file is fake or genuine"
    );

    expect(LIMITATIONS).toEqual([
      "An exact match means the file is identical to one that was registered. It does not confirm the content is true or authentic.",
      "No match does not mean a file is fake. It may simply never have been registered.",
      "Version relationships are declared by whoever registered them. OriginTrace does not detect edits that were never registered.",
    ]);
  });
});
