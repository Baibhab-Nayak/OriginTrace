const UUID_LOWER_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KEY_ID_RE = /^[0-9a-f]{16}$/;

export function recordFilename(recordId: string): string {
  if (!UUID_LOWER_RE.test(recordId)) {
    throw new Error("Invalid record id");
  }
  return `${recordId}.origintrace.json`;
}

export function keyFilename(keyId: string): string {
  if (!KEY_ID_RE.test(keyId)) {
    throw new Error("Invalid key id");
  }
  return `${keyId}.pub.pem`;
}

export function bundleFilename(recordId: string): string {
  if (!UUID_LOWER_RE.test(recordId)) {
    throw new Error("Invalid record id");
  }
  return `${recordId}.chain.zip`;
}

export function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);

  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export function downloadText(
  filename: string,
  text: string,
  mime = "text/plain;charset=utf-8"
): void {
  downloadBlob(filename, new Blob([text], { type: mime }));
}

export function downloadJson(filename: string, data: unknown): void {
  downloadText(
    filename,
    `${JSON.stringify(data, null, 2)}\n`,
    "application/json"
  );
}
