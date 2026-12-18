import { afterEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  apiFetch,
  setAuthTokenGetter,
  setUnauthorizedHandler,
} from "./client";
import { getRecord } from "./endpoints";

describe("apiFetch and endpoints", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    setAuthTokenGetter(() => null);
    setUnauthorizedHandler(null);
  });

  it("returns parsed JSON on success and undefined on 204", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify({ status: "ok" }), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiFetch<{ status: string }>("/health")).resolves.toEqual({
      status: "ok",
    });

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(
      apiFetch<void>("/auth/logout", { method: "POST" })
    ).resolves.toBeUndefined();
  });

  it("parses standard error shape and non-JSON responses into ApiError", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: "validation_error",
            message: "The request was invalid.",
            fields: [{ field: "body.email", problem: "Invalid email" }],
          },
        }),
        { status: 422 }
      )
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(apiFetch("/auth/register", { method: "POST", json: {} })).rejects.toMatchObject({
      name: "ApiError",
      status: 422,
      code: "validation_error",
      fields: [{ field: "body.email", problem: "Invalid email" }],
    });

    fetchMock.mockResolvedValueOnce(new Response("<html>502</html>", { status: 502 }));
    await expect(apiFetch("/health")).rejects.toMatchObject({
      status: 502,
      code: "bad_response",
    });
  });

  it("maps network failure and timeout and rethrows caller abort", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValueOnce(new TypeError("Failed to fetch"))
    );
    await expect(apiFetch("/health")).rejects.toMatchObject({
      code: "network_error",
    });

    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init?: RequestInit) => {
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        });
      })
    );

    const timeoutPromise = apiFetch("/health", { timeoutMs: 100 });
    const assertion = expect(timeoutPromise).rejects.toMatchObject({
      code: "timeout",
    });
    await vi.advanceTimersByTimeAsync(120);
    await assertion;

    const caller = new AbortController();
    const abortPromise = apiFetch("/health", { signal: caller.signal });
    caller.abort();
    await expect(abortPromise).rejects.toMatchObject({ name: "AbortError" });
  });

  it("handles FormData headers, auth header, 401 handler, token secrecy, and path encoding", async () => {
    const secretToken = "super-secret-bearer-token-value";
    setAuthTokenGetter(() => secretToken);
    const onUnauth = vi.fn();
    setUnauthorizedHandler(onUnauth);

    const fetchMock = vi.fn().mockImplementation(async () => {
      return new Response(
        JSON.stringify({
          error: { code: "unauthorized", message: "Authentication required." },
        }),
        { status: 401 }
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    const fd = new FormData();
    fd.append("registered_by", "alice");
    await expect(
      apiFetch("/records", { method: "POST", formData: fd, auth: true })
    ).rejects.toBeInstanceOf(ApiError);

    const firstCallInit = fetchMock.mock.calls[0]?.[1] as RequestInit;
    const firstHeaders = firstCallInit.headers as Headers;
    expect(firstHeaders.get("Content-Type")).toBeNull();
    expect(firstHeaders.get("Authorization")).toBe(`Bearer ${secretToken}`);
    expect(onUnauth).toHaveBeenCalledTimes(1);

    // Non-auth 401 does NOT invoke unauthorizedHandler or attach Authorization
    await expect(apiFetch("/auth/login", { auth: false })).rejects.toThrow();
    const secondHeaders = (fetchMock.mock.calls[1]?.[1] as RequestInit)
      .headers as Headers;
    expect(secondHeaders.get("Authorization")).toBeNull();
    expect(onUnauth).toHaveBeenCalledTimes(1);

    // Token never appears in thrown error message
    try {
      await getRecord("id/with spaces");
    } catch (err) {
      expect((err as Error).message).not.toContain(secretToken);
    }
    expect(fetchMock.mock.calls[2]?.[0]).toBe("/api/records/id%2Fwith%20spaces");
  });
});
