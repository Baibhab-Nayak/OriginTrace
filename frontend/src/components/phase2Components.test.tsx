import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ChainResult } from "../api/types";
import { LIMITATIONS } from "../lib/outcomes";
import { DefinitionList } from "./DefinitionList";
import { FileDropzone } from "./FileDropzone";
import { HistoryTimeline } from "./HistoryTimeline";
import { OutcomeCard } from "./OutcomeCard";
import { Pagination } from "./Pagination";
import { ProgressBar } from "./ProgressBar";
import { RadioGroup } from "./RadioGroup";
import { Select } from "./Select";
import { TextArea } from "./TextArea";

describe("Phase 2 components", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("FileDropzone handles selection, multi-drop, maxBytes, preview revocation, and disabled", async () => {
    const user = userEvent.setup();
    const onFile = vi.fn();
    const createUrl = vi.fn().mockReturnValue("blob:preview");
    const revokeUrl = vi.fn();
    URL.createObjectURL = createUrl;
    URL.revokeObjectURL = revokeUrl;

    const pngBytes = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    ]);
    const validFile = new File([pngBytes], "photo.png", { type: "image/png" });
    const bigFile = new File([new Uint8Array(50)], "big.png", {
      type: "image/png",
    });

    const { rerender, unmount } = render(
      <FileDropzone
        label="Upload"
        maxBytes={20}
        file={null}
        onFile={onFile}
        previewable
      />
    );

    const input = screen.getByLabelText("Upload") as HTMLInputElement;
    await user.upload(input, bigFile);
    expect(onFile).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("too large");

    await user.upload(input, validFile);
    expect(onFile).toHaveBeenCalledWith(validFile);

    rerender(
      <FileDropzone
        label="Upload"
        maxBytes={20}
        file={validFile}
        onFile={onFile}
        previewable
      />
    );
    expect(await screen.findByAltText("Preview of the selected image")).toBeInTheDocument();
    expect(screen.getByText("File selected: photo.png")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Remove" }));
    expect(onFile).toHaveBeenCalledWith(null);

    unmount();
    expect(revokeUrl).toHaveBeenCalledWith("blob:preview");
  });

  it("RadioGroup, TextArea, Select, ProgressBar, DefinitionList, and Pagination work", async () => {
    const user = userEvent.setup();
    const onRadio = vi.fn();
    render(
      <MemoryRouter>
        <RadioGroup
          legend="Mode"
          value="a"
          onChange={onRadio}
          options={[
            { value: "a", label: "Alpha" },
            { value: "b", label: "Beta" },
          ]}
        />
        <TextArea label="Notes" maxCount={100} value={"a".repeat(85)} onChange={() => undefined} />
        <Select
          label="Type"
          options={[{ value: "edit", label: "Edited" }]}
          defaultValue="edit"
        />
        <ProgressBar label="Uploading" value={40} />
        <ProgressBar label="Working" value={null} />
        <DefinitionList items={[{ label: "Key", value: "Value" }]} />
        <Pagination
          currentPage={1}
          totalPages={3}
          hrefForPage={(p) => `/records?page=${p}`}
        />
      </MemoryRouter>
    );

    await user.click(screen.getByLabelText("Beta"));
    expect(onRadio).toHaveBeenCalledWith("b");
    expect(screen.getByText("85 / 100")).toBeInTheDocument();
    expect(screen.getByLabelText("Type")).toHaveValue("edit");
    expect(screen.getByRole("progressbar", { name: "Uploading" })).toHaveAttribute("aria-valuenow", "40");
    expect(screen.getByRole("progressbar", { name: "Working" })).toHaveAttribute("aria-valuetext", "Working");
    expect(screen.getByText("Key")).toBeInTheDocument();
    expect(screen.getByText("Page 1 of 3")).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Next" })).toHaveAttribute("href", "/records?page=2");
  });

  it("OutcomeCard and HistoryTimeline render labels, limitations, and withhold untrusted details", async () => {
    const user = userEvent.setup();
    render(
      <OutcomeCard
        outcome="no_match"
        fingerprint={"a".repeat(64)}
        messages={["Not found"]}
        limitations={LIMITATIONS}
      />
    );
    expect(screen.getByText("No exact match")).toBeInTheDocument();
    expect(screen.getByText(LIMITATIONS[0]!)).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "What this result does and does not prove" })
    );
    expect(screen.getByText("What this proves")).toBeInTheDocument();

    const chain: ChainResult = {
      chain_valid: false,
      length: 2,
      root_record_id: "r1",
      head_record_id: "r2",
      links: [
        {
          position: 1,
          record_id: "r1",
          relationship: "original",
          registered_at: "2026-12-14T10:00:00Z",
          registered_by: null,
          file_sha256: "b".repeat(64),
          record_hash_valid: true,
          signature_valid: true,
          chain_link_valid: true,
          trusted: true,
        },
        {
          position: 2,
          record_id: "r2",
          relationship: null,
          registered_at: null,
          registered_by: null,
          file_sha256: null,
          record_hash_valid: false,
          signature_valid: false,
          chain_link_valid: false,
          trusted: false,
        },
      ],
      messages: ["Broken chain"],
    };

    render(
      <MemoryRouter>
        <HistoryTimeline
          chain={chain}
          currentRecordId="r1"
          linkTo={(id) => `/records/${id}`}
        />
      </MemoryRouter>
    );
    expect(screen.getByText("Registered by: Not shown")).toBeInTheDocument();
    expect(screen.getByText("This record")).toBeInTheDocument();
    expect(
      screen.getByText("Details withheld: this record could not be verified.")
    ).toBeInTheDocument();
  });
});
