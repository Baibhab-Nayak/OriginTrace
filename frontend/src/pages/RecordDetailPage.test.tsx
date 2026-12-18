import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import * as downloadLib from "../lib/download";
import { RecordDetailPage } from "./RecordDetailPage";

vi.mock("../api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/endpoints")>();
  return {
    ...actual,
    getRecord: vi.fn(),
    getHistory: vi.fn(),
  };
});

const REC_ID = "550e8400-e29b-41d4-a716-446655440000";

describe("RecordDetailPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders metadata without GPS values, timeline, raw JSON, download, and 404", async () => {
    const user = userEvent.setup();
    const dlSpy = vi
      .spyOn(downloadLib, "downloadJson")
      .mockImplementation(() => undefined);

    const envelope = {
      record: {
        schema_version: 1,
        record_id: REC_ID,
        file_sha256: "a".repeat(64),
        file_size: 2048,
        mime_type: "image/jpeg",
        registered_at: "2026-12-14T10:00:00Z",
        registered_by: "alice",
        metadata: {
          format: "JPEG",
          mime_type: "image/jpeg",
          width: 800,
          height: 600,
          mode: "RGB",
          file_size: 2048,
          has_exif: true,
          has_gps: true,
          exif: { Make: "Canon", GPSInfo: "12.345, 67.890" },
        },
        relationship: "edit",
        parent_record_id: "00000000-0000-4000-8000-000000000001",
        parent_record_hash: "c".repeat(64),
        declared_note: "Line 1\nLine 2",
      },
      record_hash: "b".repeat(64),
      signature: "sig",
      public_key_id: "0123456789abcdef",
    };

    const history = {
      chain_valid: true,
      length: 1,
      root_record_id: REC_ID,
      head_record_id: REC_ID,
      links: [
        {
          position: 1,
          record_id: REC_ID,
          relationship: "edit",
          registered_at: "2026-12-14T10:00:00Z",
          registered_by: "alice",
          file_sha256: "a".repeat(64),
          record_hash_valid: true,
          signature_valid: true,
          chain_link_valid: true,
          trusted: true,
        },
      ],
      messages: ["Intact."],
    };

    vi.mocked(endpoints.getRecord).mockResolvedValueOnce(envelope);
    vi.mocked(endpoints.getHistory).mockResolvedValueOnce(history);

    render(
      <MemoryRouter initialEntries={[`/records/${REC_ID}`]}>
        <Routes>
          <Route path="/records/:recordId" element={<RecordDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() =>
      expect(screen.getByText("800 x 600 px")).toBeInTheDocument()
    );
    expect(
      screen.getByRole("link", { name: "Previous version" })
    ).toBeInTheDocument();
    expect(
      screen.getByLabelText("Record details").textContent
    ).not.toContain("12.345");

    await user.click(
      screen.getByRole("button", { name: "Download record file" })
    );
    expect(dlSpy).toHaveBeenCalledWith(`${REC_ID}.origintrace.json`, envelope);

    // 404 state
    vi.mocked(endpoints.getRecord).mockRejectedValueOnce(
      new ApiError(404, "not_found", "Record not found.")
    );
    vi.mocked(endpoints.getHistory).mockRejectedValueOnce(
      new ApiError(404, "not_found", "Record not found.")
    );

    render(
      <MemoryRouter initialEntries={[`/records/${REC_ID}`]}>
        <Routes>
          <Route path="/records/:recordId" element={<RecordDetailPage />} />
        </Routes>
      </MemoryRouter>
    );
    expect(await screen.findByText("Record not found.")).toBeInTheDocument();
  });
});
