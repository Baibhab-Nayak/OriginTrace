import type { ErrorField } from "./types";

export class ApiError extends Error {
  status: number;
  code: string;
  fields?: ErrorField[];
  retryAfterSeconds?: number;

  constructor(
    status: number,
    code: string,
    message: string,
    fields?: ErrorField[],
    retryAfterSeconds?: number
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export interface UploadProgress {
  loaded: number;
  total: number;
  fraction: number | null;
}

export interface ApiFetchOptions {
  method?: string;
  json?: unknown;
  formData?: FormData;
  signal?: AbortSignal;
  auth?: boolean;
  timeoutMs?: number;
}

export interface ApiUploadOptions {
  onProgress?: (progress: UploadProgress) => void;
  signal?: AbortSignal;
  auth?: boolean;
  timeoutMs?: number;
}

type TokenGetter = () => string | null;
type UnauthorizedHandler = () => void;

let tokenGetter: TokenGetter = () => null;
let unauthorizedHandler: UnauthorizedHandler | null = null;

export function setAuthTokenGetter(fn: TokenGetter): void {
  tokenGetter = fn;
}

export function setUnauthorizedHandler(fn: UnauthorizedHandler | null): void {
  unauthorizedHandler = fn;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === "AbortError";
}

function parseRetryAfter(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  return parsed > 0 ? parsed : undefined;
}

function parseErrorPayload(
  status: number,
  parsed: unknown,
  retryAfterSeconds?: number
): ApiError {
  if (
    typeof parsed === "object" &&
    parsed !== null &&
    "error" in parsed &&
    typeof (parsed as { error: unknown }).error === "object" &&
    (parsed as { error: unknown }).error !== null
  ) {
    const errObj = (
      parsed as {
        error: { code?: unknown; message?: unknown; fields?: unknown };
      }
    ).error;
    if (typeof errObj.code === "string" && typeof errObj.message === "string") {
      const fields = Array.isArray(errObj.fields)
        ? (errObj.fields as ErrorField[])
        : undefined;
      return new ApiError(
        status,
        errObj.code,
        errObj.message,
        fields,
        retryAfterSeconds
      );
    }
  }
  return new ApiError(
    status,
    "bad_response",
    "The server sent an unexpected response.",
    undefined,
    retryAfterSeconds
  );
}

export async function apiFetch<T>(
  path: string,
  options: ApiFetchOptions = {}
): Promise<T> {
  const {
    method = "GET",
    json,
    formData,
    signal: callerSignal,
    auth = false,
    timeoutMs = formData ? 60_000 : 30_000,
  } = options;

  const headers = new Headers();
  let body: BodyInit | undefined;

  if (json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(json);
  } else if (formData !== undefined) {
    body = formData;
  }

  if (auth) {
    const token = tokenGetter();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  const timeoutController = new AbortController();
  let timedOut = false;
  const timeoutId = globalThis.setTimeout(() => {
    timedOut = true;
    timeoutController.abort();
  }, timeoutMs);

  let combinedSignal: AbortSignal;
  const cleanupCallbacks: Array<() => void> = [];

  if (callerSignal) {
    if (typeof AbortSignal.any === "function") {
      combinedSignal = AbortSignal.any([callerSignal, timeoutController.signal]);
    } else {
      const merged = new AbortController();
      const onCallerAbort = () => merged.abort(callerSignal.reason);
      const onTimeoutAbort = () => merged.abort();
      if (callerSignal.aborted) {
        merged.abort(callerSignal.reason);
      } else {
        callerSignal.addEventListener("abort", onCallerAbort, { once: true });
        cleanupCallbacks.push(() =>
          callerSignal.removeEventListener("abort", onCallerAbort)
        );
      }
      timeoutController.signal.addEventListener("abort", onTimeoutAbort, {
        once: true,
      });
      cleanupCallbacks.push(() =>
        timeoutController.signal.removeEventListener("abort", onTimeoutAbort)
      );
      combinedSignal = merged.signal;
    }
  } else {
    combinedSignal = timeoutController.signal;
  }

  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers,
      body,
      signal: combinedSignal,
    });
  } catch (err) {
    globalThis.clearTimeout(timeoutId);
    for (const cleanup of cleanupCallbacks) cleanup();

    if (callerSignal?.aborted) {
      if (isAbortError(err)) {
        throw err;
      }
      throw new DOMException("Aborted", "AbortError");
    }
    if (timedOut || isAbortError(err)) {
      throw new ApiError(
        0,
        "timeout",
        "The request timed out. Please try again."
      );
    }
    throw new ApiError(
      0,
      "network_error",
      "Could not reach the server. Check your connection and try again."
    );
  }

  globalThis.clearTimeout(timeoutId);
  for (const cleanup of cleanupCallbacks) cleanup();

  if (response.status === 204) {
    return undefined as T;
  }

  if (!response.ok) {
    if (response.status === 401 && auth) {
      unauthorizedHandler?.();
    }
    const retryAfterSeconds = parseRetryAfter(
      response.headers.get("Retry-After")
    );

    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new ApiError(
        response.status,
        "bad_response",
        "The server sent an unexpected response.",
        undefined,
        retryAfterSeconds
      );
    }

    throw parseErrorPayload(response.status, parsed, retryAfterSeconds);
  }

  return (await response.json()) as T;
}

export async function apiBlob(
  path: string,
  options: { signal?: AbortSignal; auth?: boolean; timeoutMs?: number } = {}
): Promise<Blob> {
  const { signal: callerSignal, auth = false, timeoutMs = 30_000 } = options;
  const headers = new Headers();
  if (auth) {
    const token = tokenGetter();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  const timeoutController = new AbortController();
  let timedOut = false;
  const timeoutId = globalThis.setTimeout(() => {
    timedOut = true;
    timeoutController.abort();
  }, timeoutMs);

  let combinedSignal: AbortSignal = timeoutController.signal;
  const cleanupCallbacks: Array<() => void> = [];
  if (callerSignal) {
    if (typeof AbortSignal.any === "function") {
      combinedSignal = AbortSignal.any([callerSignal, timeoutController.signal]);
    } else {
      const merged = new AbortController();
      const onCallerAbort = () => merged.abort(callerSignal.reason);
      const onTimeoutAbort = () => merged.abort();
      if (callerSignal.aborted) {
        merged.abort(callerSignal.reason);
      } else {
        callerSignal.addEventListener("abort", onCallerAbort, { once: true });
        cleanupCallbacks.push(() =>
          callerSignal.removeEventListener("abort", onCallerAbort)
        );
      }
      timeoutController.signal.addEventListener("abort", onTimeoutAbort, {
        once: true,
      });
      cleanupCallbacks.push(() =>
        timeoutController.signal.removeEventListener("abort", onTimeoutAbort)
      );
      combinedSignal = merged.signal;
    }
  }

  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method: "GET",
      headers,
      signal: combinedSignal,
    });
  } catch (err) {
    globalThis.clearTimeout(timeoutId);
    for (const cleanup of cleanupCallbacks) cleanup();
    if (callerSignal?.aborted) {
      if (isAbortError(err)) throw err;
      throw new DOMException("Aborted", "AbortError");
    }
    if (timedOut || isAbortError(err)) {
      throw new ApiError(
        0,
        "timeout",
        "The request timed out. Please try again."
      );
    }
    throw new ApiError(
      0,
      "network_error",
      "Could not reach the server. Check your connection and try again."
    );
  }

  globalThis.clearTimeout(timeoutId);
  for (const cleanup of cleanupCallbacks) cleanup();

  if (!response.ok) {
    if (response.status === 401 && auth) {
      unauthorizedHandler?.();
    }
    const retryAfterSeconds = parseRetryAfter(
      response.headers.get("Retry-After")
    );
    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new ApiError(
        response.status,
        "bad_response",
        "The server sent an unexpected response.",
        undefined,
        retryAfterSeconds
      );
    }
    throw parseErrorPayload(response.status, parsed, retryAfterSeconds);
  }

  return await response.blob();
}

export function apiUpload<T>(
  path: string,
  formData: FormData,
  options: ApiUploadOptions = {}
): Promise<T> {
  const {
    onProgress,
    signal: callerSignal,
    auth = false,
    timeoutMs = 120_000,
  } = options;

  return new Promise<T>((resolve, reject) => {
    if (callerSignal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }

    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api${path}`);
    xhr.timeout = timeoutMs;

    if (auth) {
      const token = tokenGetter();
      if (token) {
        xhr.setRequestHeader("Authorization", `Bearer ${token}`);
      }
    }

    let settled = false;
    const finish = () => {
      if (callerSignal) {
        callerSignal.removeEventListener("abort", onCallerAbort);
      }
    };

    const onCallerAbort = () => {
      if (settled) return;
      settled = true;
      xhr.abort();
      finish();
      reject(new DOMException("Aborted", "AbortError"));
    };

    if (callerSignal) {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }

    if (xhr.upload && onProgress) {
      xhr.upload.addEventListener("progress", (event) => {
        const fraction =
          event.lengthComputable && event.total > 0
            ? Math.min(1, event.loaded / event.total)
            : null;
        onProgress({
          loaded: event.loaded,
          total: event.total,
          fraction,
        });
      });
    }

    xhr.addEventListener("load", () => {
      if (settled) return;
      settled = true;
      finish();

      if (xhr.status === 204) {
        resolve(undefined as T);
        return;
      }

      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as T);
        } catch {
          reject(
            new ApiError(
              xhr.status,
              "bad_response",
              "The server sent an unexpected response."
            )
          );
        }
        return;
      }

      if (xhr.status === 401 && auth) {
        unauthorizedHandler?.();
      }

      const retryAfterSeconds = parseRetryAfter(
        xhr.getResponseHeader("Retry-After")
      );
      let parsed: unknown;
      try {
        parsed = JSON.parse(xhr.responseText);
      } catch {
        reject(
          new ApiError(
            xhr.status,
            "bad_response",
            "The server sent an unexpected response.",
            undefined,
            retryAfterSeconds
          )
        );
        return;
      }

      reject(parseErrorPayload(xhr.status, parsed, retryAfterSeconds));
    });

    xhr.addEventListener("error", () => {
      if (settled) return;
      settled = true;
      finish();
      reject(
        new ApiError(
          0,
          "network_error",
          "Could not reach the server. Check your connection and try again."
        )
      );
    });

    xhr.addEventListener("timeout", () => {
      if (settled) return;
      settled = true;
      finish();
      reject(
        new ApiError(
          0,
          "timeout",
          "The request timed out. Please try again."
        )
      );
    });

    xhr.addEventListener("abort", () => {
      if (settled) return;
      settled = true;
      finish();
      reject(new DOMException("Aborted", "AbortError"));
    });

    xhr.send(formData);
  });
}
