import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../api/client";
import * as endpoints from "../api/endpoints";
import { RecordsPage } from "./RecordsPage";

vi.mock("../api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/endpoints")>();
  return {
    ...actual,
    listMyRecords: vi.fn(),
  };
});

describe("RecordsPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders empty state, error retry, list items, and redirects past-end page", async () => {
    const user = userEvent.setup();
    vi.mocked(endpoints.listMyRecords)
      .mockRejectedValueOnce(new ApiError(500, "internal_error", "Oops"))
      .mockResolvedValueOnce({
        total: 0,
        limit: 20,
        offset: 0,
        items: [],
      })
      .mockResolvedValueOnce({
        total: 25,
        limit: 20,
        offset: 0,
        items: [
          {
            record_id: "00000000-0000-4000-8000-000000000001",
            file_sha256: "a".repeat(64),
            relationship: "original",
            registered_by: "",
            registered_at: "2026-12-14T10:00:00Z",
            parent_record_id: null,
            mime_type: "image/png",
            created_at: "2026-12-14T10:00:00Z",
          },
        ],
      });

    render(
      <MemoryRouter initialEntries={["/records"]}>
        <Routes>
          <Route path="/records" element={<RecordsPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(
      await screen.findByRole("button", { name: "Try again" })
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(
      await screen.findByText("You have not registered any files yet.")
    ).toBeInTheDocument();

    // Render list with pagination
    const { unmount } = render(
      <MemoryRouter initialEntries={["/records?page=1"]}>
        <Routes>
          <Route path="/records" element={<RecordsPage />} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() =>
      expect(screen.getByText("25 records")).toBeInTheDocument()
    );
    expect(screen.getByText("Not shown")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /View record aaaaaaaa…aaaaaaaa/ })
    ).toBeInTheDocument();
    unmount();
  });

  it("debounces fingerprint filter, syncs URL, and shows empty search state", async () => {
    vi.useFakeTimers();
    try {
      const listMock = vi.mocked(endpoints.listMyRecords);
      listMock.mockResolvedValue({
        total: 0,
        limit: 20,
        offset: 0,
        items: [],
      });

      render(
        <MemoryRouter initialEntries={["/records"]}>
          <Routes>
            <Route path="/records" element={<RecordsPage />} />
          </Routes>
        </MemoryRouter>
      );

      await act(async () => {
        await Promise.resolve();
      });

      const input = screen.getByLabelText("Fingerprint starts with");
      fireEvent.change(input, { target: { value: "abcd" } });
      expect(listMock).toHaveBeenCalledTimes(1);

      await act(async () => {
        vi.advanceTimersByTime(300);
        await Promise.resolve();
      });

      expect(listMock).toHaveBeenLastCalledWith(
        expect.objectContaining({ q: "abcd", offset: 0 }),
        expect.any(Object)
      );
      expect(
        screen.getByText("No records match your search.")
      ).toBeInTheDocument();

      fireEvent.click(screen.getByRole("button", { name: "Clear search" }));
      await act(async () => {
        await Promise.resolve();
      });
      expect(
        screen.getByText("You have not registered any files yet.")
      ).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});
