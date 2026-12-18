import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import * as endpoints from "../api/endpoints";
import * as downloadLib from "../lib/download";
import { KeysPage } from "./KeysPage";

vi.mock("../api/endpoints", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/endpoints")>();
  return {
    ...actual,
    listKeys: vi.fn(),
    getKey: vi.fn(),
  };
});

describe("KeysPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("handles loading, error retry, empty, key details, XSS safety, and download", async () => {
    const user = userEvent.setup();
    const listKeysMock = vi.mocked(endpoints.listKeys);
    const getKeyMock = vi.mocked(endpoints.getKey);
    const downloadSpy = vi
      .spyOn(downloadLib, "downloadText")
      .mockImplementation(() => {});

    listKeysMock.mockRejectedValueOnce(new Error("fail"));
    render(
      <MemoryRouter>
        <KeysPage />
      </MemoryRouter>
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not load public keys."
    );

    listKeysMock.mockResolvedValueOnce({ keys: [] });
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(
      await screen.findByText("No signing keys have been registered yet.")
    ).toBeInTheDocument();

    listKeysMock.mockResolvedValueOnce({
      keys: [
        {
          key_id: "0123456789abcdef",
          algorithm: "Ed25519",
          status: "active",
          created_at: "2026-12-14T10:30:00Z",
        },
        {
          key_id: "fedcba9876543210",
          algorithm: "Ed25519",
          status: "retired",
          created_at: "2026-12-13T10:30:00Z",
        },
      ],
    });

    const { container } = render(
      <MemoryRouter>
        <KeysPage />
      </MemoryRouter>
    );
    expect(await screen.findByText("0123456789abcdef")).toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("Retired")).toBeInTheDocument();
    expect(
      screen.getByText(
        "A retired key no longer signs new records. Records it signed before retirement still verify."
      )
    ).toBeInTheDocument();

    getKeyMock.mockRejectedValueOnce(new Error("boom"));
    const showButtons = screen.getAllByRole("button", {
      name: "Show public key",
    });
    await user.click(showButtons[0]!);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Could not load public key PEM."
    );

    const maliciousPem =
      "-----BEGIN PUBLIC KEY-----\n<b>x</b>\n-----END PUBLIC KEY-----";
    getKeyMock.mockResolvedValueOnce({
      key_id: "0123456789abcdef",
      algorithm: "Ed25519",
      status: "active",
      public_key_pem: maliciousPem,
      created_at: "2026-12-14T10:30:00Z",
    });
    await user.click(
      screen.getAllByRole("button", { name: "Show public key" })[0]!
    );

    const pre = await screen.findByLabelText("Public key PEM");
    expect(pre).toHaveTextContent("<b>x</b>");
    expect(container.querySelector("b")).toBeNull();

    await user.click(screen.getByRole("button", { name: "Download .pem" }));
    expect(downloadSpy).toHaveBeenCalledWith(
      "0123456789abcdef.pub.pem",
      maliciousPem,
      "application/x-pem-file"
    );
    await waitFor(() => expect(getKeyMock).toHaveBeenCalledTimes(2));
  });

  it("has no axe violations in list and empty states across themes", async () => {
    const listKeysMock = vi.mocked(endpoints.listKeys);
    for (const items of [
      [],
      [
        {
          key_id: "0123456789abcdef",
          algorithm: "Ed25519",
          status: "active" as const,
          created_at: "2026-12-14T10:30:00Z",
        },
      ],
    ]) {
      for (const theme of ["light", "dark"] as const) {
        document.documentElement.setAttribute("data-theme", theme);
        listKeysMock.mockResolvedValueOnce({ keys: items });
        const { container, unmount } = render(
          <MemoryRouter>
            <KeysPage />
          </MemoryRouter>
        );
        if (items.length === 0) {
          await screen.findByText("No signing keys have been registered yet.");
        } else {
          await screen.findByText("0123456789abcdef");
        }
        const results = await axe(container, {
          rules: { "color-contrast": { enabled: false } },
        });
        expect(results.violations).toEqual([]);
        unmount();
      }
    }
  });
});
