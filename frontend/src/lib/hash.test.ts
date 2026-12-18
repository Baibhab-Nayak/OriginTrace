// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { HashError, sha256Hex } from "./hash";

describe("sha256Hex", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("hashes 'abc' to the standard SHA-256 vector", async () => {
    const blob = new Blob(["abc"]);
    await expect(sha256Hex(blob)).resolves.toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
  });

  it("throws HashError on empty or oversized blobs", async () => {
    await expect(sha256Hex(new Blob([]))).rejects.toBeInstanceOf(HashError);
    await expect(
      sha256Hex(new Blob(["123456"]), 5)
    ).rejects.toBeInstanceOf(HashError);
  });

  it("throws exact HashError message when crypto.subtle is unavailable", async () => {
    vi.stubGlobal("crypto", {});
    await expect(sha256Hex(new Blob(["abc"]))).rejects.toThrow(
      "This browser cannot fingerprint files here. Use a current browser over HTTPS or localhost."
    );
  });
});
