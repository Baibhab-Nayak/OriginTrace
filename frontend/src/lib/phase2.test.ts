import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import { downloadJson, recordFilename } from "./download";
import { describeApiError } from "./errors";
import { sniffImageType } from "./files";
import { HashError } from "./hash";
import { relationshipLabel } from "./relationships";
import { cleanLabel } from "./validation";

describe("files.ts", () => {
  it("sniffs JPEG, PNG, and WebP reading at most 12 bytes", async () => {
    const jpeg = new Blob([new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00])]);
    const spy = vi.spyOn(jpeg, "slice");
    await expect(sniffImageType(jpeg)).resolves.toBe("image/jpeg");
    expect(spy).toHaveBeenCalledWith(0, 12);

    const png = new Blob([
      new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    ]);
    await expect(sniffImageType(png)).resolves.toBe("image/png");

    const webp = new Blob([
      new Uint8Array([
        0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x45, 0x42, 0x50,
      ]),
    ]);
    await expect(sniffImageType(webp)).resolves.toBe("image/webp");

    await expect(sniffImageType(new Blob(["<html></html>"]))).resolves.toBeNull();
    await expect(sniffImageType(new Blob(["GIF89a"]))).resolves.toBeNull();
    await expect(sniffImageType(new Blob(["BM\x00\x00"]))).resolves.toBeNull();
    await expect(sniffImageType(new Blob([]))).resolves.toBeNull();
  });
});

describe("download.ts", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("validates recordFilename and triggers downloadJson cleanup", () => {
    const id = "550e8400-e29b-41d4-a716-446655440000";
    expect(recordFilename(id)).toBe(`${id}.origintrace.json`);

    for (const bad of ["../x", "abc", id.toUpperCase(), ""]) {
      expect(() => recordFilename(bad)).toThrow("Invalid record id");
    }

    const createUrl = vi.fn().mockReturnValue("blob:mock");
    const revokeUrl = vi.fn();
    URL.createObjectURL = createUrl;
    URL.revokeObjectURL = revokeUrl;
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);

    downloadJson("test.json", { ok: true });
    expect(createUrl).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(revokeUrl).toHaveBeenCalledWith("blob:mock");
  });
});

describe("validation.ts", () => {
  it("normalizes NFC, trims, converts newlines, and rejects bad characters", () => {
    expect(
      cleanLabel("  e\u0301  ", { field: "Name", max: 50 })
    ).toEqual({ ok: true, value: "\u00e9" });

    expect(
      cleanLabel("Zoë 日本語 \u{1f468}\u200d\u{1f469}\u200d\u{1f467}", {
        field: "Name",
        max: 50,
      })
    ).toEqual({
      ok: true,
      value: "Zoë 日本語 \u{1f468}\u200d\u{1f469}\u200d\u{1f467}",
    });

    expect(
      cleanLabel("a\r\nb", { field: "Note", max: 50, allowNewlines: true })
    ).toEqual({ ok: true, value: "a\nb" });

    for (const bad of ["a\x00b", "a\tb", "a\u202eb", "a\u200bb", "a\ufeffb", "a\u2066b"]) {
      const res = cleanLabel(bad, { field: "Name", max: 50 });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.message).not.toContain(bad);
    }

    expect(cleanLabel("   ", { field: "Name", min: 1, max: 5 }).ok).toBe(false);
    expect(cleanLabel("123456", { field: "Name", min: 1, max: 5 }).ok).toBe(
      false
    );
  });
});

describe("errors.ts and relationships.ts", () => {
  it("maps every ApiError, HashError, AbortError, and unknown error", () => {
    expect(describeApiError(new DOMException("Aborted", "AbortError"))).toBeNull();
    expect(describeApiError(new HashError("Empty file"))).toEqual({
      message: "Empty file",
    });
    expect(
      describeApiError(
        new ApiError(429, "rate_limited", "raw", undefined, 15)
      )
    ).toEqual({ message: "Too many requests. Try again in 15 seconds." });
    expect(
      describeApiError(new ApiError(429, "rate_limited", "raw"))
    ).toEqual({ message: "Too many requests. Try again in a little while." });
    expect(
      describeApiError(new ApiError(413, "payload_too_large", "raw"))?.message
    ).toContain("larger than the server allows");
    expect(
      describeApiError(new ApiError(415, "unsupported_media_type", "raw"))?.message
    ).toContain("JPEG, PNG and WebP");
    expect(
      describeApiError(new ApiError(409, "duplicate_record", "raw"))?.message
    ).toContain("already registered");
    expect(
      describeApiError(new ApiError(409, "version_conflict", "raw"))?.message
    ).toContain("history could not be extended");
    expect(
      describeApiError(new ApiError(404, "not_found", "raw"))?.message
    ).toBe("Record not found.");
    expect(
      describeApiError(new ApiError(503, "signing_unavailable", "raw"))?.message
    ).toContain("signing key is not available");
    expect(
      describeApiError(
        new ApiError(422, "validation_error", "raw", [
          { field: "note", problem: "Too long" },
        ])
      )
    ).toEqual({
      message: "Check the highlighted fields.",
      fields: [{ field: "note", problem: "Too long" }],
    });
    expect(describeApiError(new Error("raw-secret"))).toEqual({
      message: "Something went wrong. Try again.",
    });

    expect(relationshipLabel("edit")).toBe("Edited");
    expect(relationshipLabel("unknown")).toBe("Unknown");
  });
});
