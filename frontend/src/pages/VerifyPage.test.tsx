import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import type { VerifyResponse } from "../api/types";
import { LIMITATIONS } from "../lib/outcomes";
import * as hashLib from "../lib/hash";
import { VerifyPage } from "./VerifyPage";

vi.mock("../api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/endpoints")>();
  return {
    ...actual,
    verifyHash: vi.fn(),
    verifyFile: vi.fn(),
    verifyRecord: vi.fn(),
  };
});

const SAMPLE_HASH = "a".repeat(64);

function makeVerifyRes(
  outcome: VerifyResponse["outcome"],
  registeredBy = "alice"
): VerifyResponse {
  return {
    outcome,
    file_sha256: SAMPLE_HASH,
    matches:
      outcome === "no_match"
        ? []
        : [
            {
              record_id: "00000000-0000-4000-8000-000000000001",
              registered_by: outcome === "exact_match" ? registeredBy : null,
              registered_at: "2026-12-14T10:00:00Z",
              key_status: "active",
              result: {
                outcome,
                file_hash_matches: outcome === "exact_match",
                signature_valid: outcome === "exact_match",
                record_hash_valid: outcome === "exact_match",
                chain_valid: outcome === "exact_match" ? true : null,
                record_id: "00000000-0000-4000-8000-000000000001",
                messages: ["Check completed."],
              },
              history:
                outcome === "exact_match"
                  ? {
                      chain_valid: true,
                      length: 1,
                      root_record_id: "00000000-0000-4000-8000-000000000001",
                      head_record_id: "00000000-0000-4000-8000-000000000001",
                      links: [
                        {
                          position: 1,
                          record_id: "00000000-0000-4000-8000-000000000001",
                          relationship: "original",
                          registered_at: "2026-12-14T10:00:00Z",
                          registered_by: registeredBy,
                          file_sha256: SAMPLE_HASH,
                          record_hash_valid: true,
                          signature_valid: true,
                          chain_link_valid: true,
                          trusted: true,
                        },
                      ],
                      messages: ["History intact."],
                    }
                  : null,
            },
          ],
    messages: ["Summary message."],
    limitations: LIMITATIONS,
  };
}

describe("VerifyPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("hashes locally in private mode, renders XSS safely as text, and resets", async () => {
    const user = userEvent.setup();
    vi.spyOn(hashLib, "sha256Hex").mockResolvedValue(SAMPLE_HASH);
    vi.mocked(endpoints.verifyHash).mockResolvedValue(
      makeVerifyRes("exact_match", "<img src=x onerror=alert(1)>")
    );

    render(
      <MemoryRouter>
        <VerifyPage />
      </MemoryRouter>
    );

    const file = new File(["hello"], "test.bin", { type: "application/octet-stream" });
    await user.upload(screen.getByLabelText("File to verify"), file);
    await user.click(screen.getByRole("button", { name: "Verify" }));

    await waitFor(() =>
      expect(screen.getByText("Exact match found")).toBeInTheDocument()
    );
    expect(endpoints.verifyHash).toHaveBeenCalledWith(
      SAMPLE_HASH,
      expect.anything()
    );
    expect(endpoints.verifyFile).not.toHaveBeenCalled();
    expect(
      screen.getByText("<img src=x onerror=alert(1)>")
    ).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();

    await user.click(
      screen.getByRole("button", { name: "Check another file" })
    );
    expect(screen.queryByText("Exact match found")).not.toBeInTheDocument();
  });

  it("supports upload mode, record mode, multiple matches, and mode switching", async () => {
    const user = userEvent.setup();
    vi.mocked(endpoints.verifyFile).mockResolvedValue({
      ...makeVerifyRes("no_match"),
      matches: [
        makeVerifyRes("exact_match").matches[0]!,
        makeVerifyRes("exact_match").matches[0]!,
      ],
      outcome: "exact_match",
    });

    vi.mocked(endpoints.verifyRecord).mockResolvedValue({
      outcome: "insufficient_provenance",
      file_sha256: SAMPLE_HASH,
      key_status: "active",
      result: {
        outcome: "insufficient_provenance",
        file_hash_matches: false,
        signature_valid: false,
        record_hash_valid: false,
        chain_valid: null,
        record_id: null,
        messages: ["Bad signature"],
      },
      messages: ["Bad signature"],
      limitations: LIMITATIONS,
    });

    render(
      <MemoryRouter>
        <VerifyPage />
      </MemoryRouter>
    );

    await user.click(screen.getByLabelText(/Upload the file/));
    const file = new File(["data"], "photo.png", { type: "image/png" });
    await user.upload(screen.getByLabelText("File to verify"), file);
    await user.click(screen.getByRole("button", { name: "Verify" }));

    await waitFor(() =>
      expect(screen.getByText("Registered record 1 of 2")).toBeInTheDocument()
    );

    // Switch to record mode clears results
    await user.click(screen.getByLabelText(/Check with a record file/));
    expect(screen.queryByText("Registered record 1 of 2")).not.toBeInTheDocument();

    const badRec = new File(["[1,2]"], "bad.json", { type: "application/json" });
    await user.upload(screen.getByLabelText("Record file (.json)"), badRec);
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(
      await screen.findByText("This is not a valid record file.")
    ).toBeInTheDocument();

    const goodRec = new File(['{"record":{}}'], "good.json", {
      type: "application/json",
    });
    await user.upload(screen.getByLabelText("Record file (.json)"), goodRec);
    await user.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() =>
      expect(screen.getByText("Insufficient provenance")).toBeInTheDocument()
    );
  });

  it("handles Cancel, stale responses, and 429 rate-limit countdown", async () => {
    const user = userEvent.setup();
    vi.spyOn(hashLib, "sha256Hex").mockResolvedValue(SAMPLE_HASH);

    let rejectFirst!: (err: unknown) => void;
    vi.mocked(endpoints.verifyHash)
      .mockImplementationOnce(
        () =>
          new Promise((_res, rej) => {
            rejectFirst = rej;
          })
      )
      .mockRejectedValueOnce(
        new ApiError(429, "rate_limited", "Too many", undefined, 2)
      );

    render(
      <MemoryRouter>
        <VerifyPage />
      </MemoryRouter>
    );

    const file = new File(["hello"], "test.bin");
    await user.upload(screen.getByLabelText("File to verify"), file);
    await user.click(screen.getByRole("button", { name: "Verify" }));

    const cancelBtn = await screen.findByRole("button", { name: "Cancel" });
    await user.click(cancelBtn);
    rejectFirst(new DOMException("Aborted", "AbortError"));

    await user.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() =>
      expect(
        screen.getByText("Too many requests. Try again in 2 seconds.")
      ).toBeInTheDocument()
    );
    expect(screen.getByRole("button", { name: "Verify" })).toBeDisabled();
  });
});
