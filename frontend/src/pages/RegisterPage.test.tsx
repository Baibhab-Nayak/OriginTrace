import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import * as downloadLib from "../lib/download";
import * as filesLib from "../lib/files";
import { RegisterPage } from "./RegisterPage";

vi.mock("../api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/endpoints")>();
  return {
    ...actual,
    registerRecord: vi.fn(),
    registerVersion: vi.fn(),
    listMyRecords: vi.fn(),
    getRecord: vi.fn(),
  };
});

const REC_ID = "550e8400-e29b-41d4-a716-446655440000";

describe("RegisterPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("validates image type and label, registers, and shows downloadable receipt", async () => {
    const user = userEvent.setup();
    vi.spyOn(filesLib, "sniffImageType")
      .mockResolvedValueOnce(null)
      .mockResolvedValue("image/png");
    const dlSpy = vi.spyOn(downloadLib, "downloadJson").mockImplementation(() => undefined);

    const mockEnvelope = {
      record: {
        schema_version: 1,
        record_id: REC_ID,
        file_sha256: "a".repeat(64),
        file_size: 10,
        mime_type: "image/png",
        registered_at: "2026-12-14T10:00:00Z",
        registered_by: "alice",
        metadata: {
          format: "PNG",
          mime_type: "image/png",
          width: 10,
          height: 10,
          mode: "RGB",
          file_size: 10,
          has_exif: false,
          has_gps: false,
          exif: {},
        },
        relationship: "original",
        parent_record_id: null,
        parent_record_hash: null,
        declared_note: null,
      },
      record_hash: "b".repeat(64),
      signature: "sig",
      public_key_id: "0123456789abcdef",
    };

    vi.mocked(endpoints.registerRecord).mockResolvedValue({
      record_id: REC_ID,
      file_sha256: "a".repeat(64),
      key_id: "0123456789abcdef",
      envelope: mockEnvelope,
    });

    render(
      <MemoryRouter>
        <RegisterPage />
      </MemoryRouter>
    );

    expect(
      screen.getByText(/GPS coordinates are never stored in a record/)
    ).toBeInTheDocument();

    const badFile = new File(["not-img"], "fake.png", { type: "image/png" });
    await user.upload(screen.getByLabelText("Image file"), badFile);
    expect(
      await screen.findByText("This file does not look like a JPEG, PNG or WebP image.")
    ).toBeInTheDocument();

    const goodFile = new File(["png"], "real.png", { type: "image/png" });
    await user.upload(screen.getByLabelText("Image file"), goodFile);
    await user.type(screen.getByLabelText(/Registered by/), "alice");
    await user.click(screen.getByRole("button", { name: "Register file" }));

    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "File registered" })).toBeInTheDocument()
    );

    await user.click(
      screen.getByRole("button", { name: "Download record file" })
    );
    expect(dlSpy).toHaveBeenCalledWith(
      `${REC_ID}.origintrace.json`,
      mockEnvelope
    );

    await user.click(
      screen.getByRole("button", { name: "Register another file" })
    );
    expect(screen.getByRole("heading", { name: "Register a file" })).toBeInTheDocument();
  });

  it("handles ?parent= 404 fallback, 409 duplicate link, and version submission", async () => {
    const user = userEvent.setup();
    vi.spyOn(filesLib, "sniffImageType").mockResolvedValue("image/png");
    vi.mocked(endpoints.getRecord).mockRejectedValueOnce(
      new ApiError(404, "not_found", "Record not found.")
    );
    vi.mocked(endpoints.listMyRecords).mockResolvedValue({
      total: 1,
      limit: 100,
      offset: 0,
      items: [
        {
          record_id: REC_ID,
          file_sha256: "a".repeat(64),
          relationship: "original",
          registered_by: "alice",
          registered_at: "2026-12-14T10:00:00Z",
          parent_record_id: null,
          mime_type: "image/png",
          created_at: "2026-12-14T10:00:00Z",
        },
      ],
    });
    vi.mocked(endpoints.registerVersion).mockRejectedValueOnce(
      new ApiError(409, "duplicate_record", "Duplicate")
    );

    render(
      <MemoryRouter initialEntries={[`/register?parent=${REC_ID}`]}>
        <RegisterPage />
      </MemoryRouter>
    );

    expect(
      await screen.findByText("That record was not found.")
    ).toBeInTheDocument();

    await user.click(screen.getByLabelText("Yes, it is a new version"));
    expect(
      await screen.findByText(/You are declaring this relationship/)
    ).toBeInTheDocument();

    const goodFile = new File(["png"], "v2.png", { type: "image/png" });
    await user.upload(screen.getByLabelText("Image file"), goodFile);
    await user.type(screen.getByLabelText(/Registered by/), "alice");
    await user.click(screen.getByRole("button", { name: "Register file" }));

    await waitFor(() =>
      expect(screen.getByRole("link", { name: "View my records" })).toBeInTheDocument()
    );
  });
});
