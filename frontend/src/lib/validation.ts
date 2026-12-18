const DISALLOWED_FORMAT_CHARS = new Set([
  "\u200b",
  "\u200e",
  "\u200f",
  "\u202a",
  "\u202b",
  "\u202c",
  "\u202d",
  "\u202e",
  "\u2060",
  "\u2066",
  "\u2067",
  "\u2068",
  "\u2069",
  "\ufeff",
]);

function isControlChar(code: number, allowNewlines: boolean): boolean {
  if (allowNewlines && code === 0x0a) {
    return false;
  }
  return (code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f);
}

function isSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdfff;
}

export interface CleanLabelOptions {
  field: string;
  min?: number;
  max: number;
  allowNewlines?: boolean;
}

export type CleanLabelResult =
  | { ok: true; value: string }
  | { ok: false; message: string };

export function cleanLabel(
  value: string,
  options: CleanLabelOptions
): CleanLabelResult {
  const { field, min = 1, max, allowNewlines = false } = options;

  let normalized = value.normalize("NFC");
  if (allowNewlines) {
    normalized = normalized.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  }
  const cleaned = normalized.trim();

  for (const ch of cleaned) {
    const code = ch.codePointAt(0) ?? 0;
    if (
      isControlChar(code, allowNewlines) ||
      isSurrogate(code) ||
      DISALLOWED_FORMAT_CHARS.has(ch)
    ) {
      return {
        ok: false,
        message: `${field} contains characters that are not allowed.`,
      };
    }
  }

  const length = Array.from(cleaned).length;
  if (length < min || length > max) {
    return {
      ok: false,
      message: `${field} must be between ${min} and ${max} characters.`,
    };
  }

  return { ok: true, value: cleaned };
}
