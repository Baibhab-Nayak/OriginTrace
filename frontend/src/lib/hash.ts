export class HashError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HashError";
  }
}

export async function sha256Hex(
  file: Blob,
  maxBytes = 100 * 1024 * 1024
): Promise<string> {
  if (file.size === 0) {
    throw new HashError("The selected file is empty.");
  }
  if (file.size > maxBytes) {
    throw new HashError("The selected file exceeds the maximum allowed size.");
  }
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new HashError(
      "This browser cannot fingerprint files here. Use a current browser over HTTPS or localhost."
    );
  }

  const buffer = await file.arrayBuffer();
  const digest = await globalThis.crypto.subtle.digest("SHA-256", buffer);
  const bytes = new Uint8Array(digest);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
