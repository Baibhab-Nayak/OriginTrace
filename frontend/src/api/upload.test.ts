import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  apiFetch,
  apiUpload,
  setAuthTokenGetter,
  setUnauthorizedHandler,
} from "./client";

class FakeXHR {
  static instances: FakeXHR[] = [];
  method = "";
  url = "";
  timeout = 0;
  status = 200;
  responseText = "{}";
  headers: Record<string, string> = {};
  responseHeaders: Record<string, string> = {};
  sentBody: unknown = null;
  aborted = false;
  listeners: Record<string, Array<(e?: unknown) => void>> = {};
  upload = {
    listeners: {} as Record<string, Array<(e: unknown) => void>>,
    addEventListener: (type: string, cb: (e: unknown) => void) => {
      this.upload.listeners[type] = this.upload.listeners[type] ?? [];
      this.upload.listeners[type]!.push(cb);
    },
  };

  constructor() {
    FakeXHR.instances.push(this);
  }

  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }

  setRequestHeader(k: string, v: string) {
    this.headers[k] = v;
  }

  getResponseHeader(k: string): string | null {
    return this.responseHeaders[k] ?? this.responseHeaders[k.toLowerCase()] ?? null;
  }

  addEventListener(type: string, cb: (e?: unknown) => void) {
    this.listeners[type] = this.listeners[type] ?? [];
    this.listeners[type]!.push(cb);
  }

  send(body: unknown) {
    this.sentBody = body;
  }

  abort() {
    this.aborted = true;
    for (const cb of this.listeners.abort ?? []) cb();
  }

  emitProgress(loaded: number, total: number, lengthComputable: boolean) {
    for (const cb of this.upload.listeners.progress ?? []) {
      cb({ loaded, total, lengthComputable });
    }
  }

  emitLoad(
    status: number,
    responseText: string,
    responseHeaders: Record<string, string> = {}
  ) {
    this.status = status;
    this.responseText = responseText;
    this.responseHeaders = responseHeaders;
    for (const cb of this.listeners.load ?? []) cb();
  }

  emitError() {
    for (const cb of this.listeners.error ?? []) cb();
  }

  emitTimeout() {
    for (const cb of this.listeners.timeout ?? []) cb();
  }
}

describe("apiUpload and Retry-After parsing", () => {
  afterEach(() => {
    FakeXHR.instances = [];
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    setAuthTokenGetter(() => null);
    setUnauthorizedHandler(null);
  });

  it("uploads with progress, sets auth only when requested, and parses JSON", async () => {
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    setAuthTokenGetter(() => "secret-tok");
    const progressEvents: Array<{ loaded: number; total: number; fraction: number | null }> = [];

    const fd = new FormData();
    fd.append("a", "b");
    const promise = apiUpload<{ ok: boolean }>("/verify", fd, {
      auth: true,
      onProgress: (p) => progressEvents.push(p),
    });

    const xhr = FakeXHR.instances[0]!;
    expect(xhr.url).toBe("/api/verify");
    expect(xhr.headers.Authorization).toBe("Bearer secret-tok");
    expect(xhr.headers["Content-Type"]).toBeUndefined();

    xhr.emitProgress(50, 100, true);
    xhr.emitProgress(75, 0, false);
    xhr.emitLoad(200, JSON.stringify({ ok: true }));

    await expect(promise).resolves.toEqual({ ok: true });
    expect(progressEvents).toEqual([
      { loaded: 50, total: 100, fraction: 0.5 },
      { loaded: 75, total: 0, fraction: null },
    ]);
  });

  it("maps 429 Retry-After, 401 unauthorized handler, network, timeout, and abort", async () => {
    vi.stubGlobal("XMLHttpRequest", FakeXHR);
    setAuthTokenGetter(() => "secret-tok");
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);

    // 429 with valid Retry-After
    const p429 = apiUpload("/verify", new FormData());
    FakeXHR.instances[0]!.emitLoad(
      429,
      JSON.stringify({ error: { code: "rate_limited", message: "Slow down" } }),
      { "Retry-After": "12" }
    );
    await expect(p429).rejects.toMatchObject({
      status: 429,
      code: "rate_limited",
      retryAfterSeconds: 12,
    });

    // Invalid Retry-After ignored
    const pInvalid = apiUpload("/verify", new FormData());
    FakeXHR.instances[1]!.emitLoad(
      429,
      JSON.stringify({ error: { code: "rate_limited", message: "Slow down" } }),
      { "Retry-After": "abc" }
    );
    await expect(pInvalid).rejects.toMatchObject({
      retryAfterSeconds: undefined,
    });

    // 401 with auth: true calls handler once and never leaks token
    const p401 = apiUpload("/records", new FormData(), { auth: true });
    FakeXHR.instances[2]!.emitLoad(
      401,
      JSON.stringify({ error: { code: "unauthorized", message: "No" } })
    );
    try {
      await p401;
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      expect((err as Error).message).not.toContain("secret-tok");
    }
    expect(onUnauth).toHaveBeenCalledTimes(1);

    // Network & timeout
    const pNet = apiUpload("/verify", new FormData());
    FakeXHR.instances[3]!.emitError();
    await expect(pNet).rejects.toMatchObject({ code: "network_error" });

    const pTo = apiUpload("/verify", new FormData());
    FakeXHR.instances[4]!.emitTimeout();
    await expect(pTo).rejects.toMatchObject({ code: "timeout" });

    // Abort via signal
    const ac = new AbortController();
    const pAb = apiUpload("/verify", new FormData(), { signal: ac.signal });
    ac.abort();
    expect(FakeXHR.instances[5]!.aborted).toBe(true);
    await expect(pAb).rejects.toMatchObject({ name: "AbortError" });
  });

  it("apiFetch parses Retry-After header", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: { code: "rate_limited", message: "Too many" },
          }),
          { status: 429, headers: { "Retry-After": "30" } }
        )
      )
    );
    await expect(apiFetch("/verify/hash")).rejects.toMatchObject({
      code: "rate_limited",
      retryAfterSeconds: 30,
    });
  });
});
