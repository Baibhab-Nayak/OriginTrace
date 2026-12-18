import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "../theme/ThemeContext";
import { Button } from "./Button";
import { CopyButton } from "./CopyButton";
import { Disclosure } from "./Disclosure";
import { TextField } from "./TextField";
import { ThemeToggle } from "./ThemeToggle";

describe("UI components", () => {
  beforeEach(() => {
    window.localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("Button renders variants, handles loading/disabled, and activates on Enter/Space", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();

    const { rerender } = render(
      <Button variant="primary" onClick={onClick}>
        Save
      </Button>
    );
    const btn = screen.getByRole("button", { name: "Save" });
    await user.click(btn);
    btn.focus();
    await user.keyboard("{Enter}");
    await user.keyboard(" ");
    expect(onClick).toHaveBeenCalledTimes(3);

    rerender(
      <Button variant="danger" loading onClick={onClick}>
        Save
      </Button>
    );
    expect(btn).toHaveAttribute("aria-busy", "true");
    await user.click(btn);
    expect(onClick).toHaveBeenCalledTimes(3);

    rerender(
      <Button variant="secondary" disabled onClick={onClick}>
        Save
      </Button>
    );
    expect(btn).toBeDisabled();
    await user.click(btn);
    expect(onClick).toHaveBeenCalledTimes(3);
  });

  it("TextField associates label/error and toggles password visibility", async () => {
    const user = userEvent.setup();
    render(
      <TextField
        label="Passphrase"
        type="password"
        error="Too short"
        hint="Use at least 10 chars"
      />
    );

    const input = screen.getByLabelText("Passphrase");
    expect(input).toHaveAttribute("type", "password");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAccessibleDescription("Use at least 10 chars Too short");

    const toggle = screen.getByRole("button", { name: "Show password" });
    expect(toggle).toHaveAttribute("aria-pressed", "false");
    await user.click(toggle);
    expect(input).toHaveAttribute("type", "text");
    expect(toggle).toHaveAttribute("aria-pressed", "true");
  });

  it("CopyButton handles clipboard success, fallback, and failure", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValueOnce(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const { rerender } = render(<CopyButton value="abc123" />);
    await user.click(screen.getByRole("button", { name: "Copy" }));
    expect(writeText).toHaveBeenCalledWith("abc123");
    expect(screen.getByText("Copied")).toBeInTheDocument();
    expect(screen.getByText("Copied to clipboard")).toBeInTheDocument();

    // Missing clipboard API -> execCommand fallback
    Object.defineProperty(navigator, "clipboard", {
      value: undefined,
      configurable: true,
    });
    const execMock = vi.fn().mockReturnValueOnce(true).mockReturnValueOnce(false);
    document.execCommand = execMock;

    rerender(<CopyButton value="def456" key="2" />);
    await user.click(screen.getByRole("button", { name: "Copy" }));
    expect(execMock).toHaveBeenCalledWith("copy");
    expect(screen.getByText("Copied")).toBeInTheDocument();

    rerender(<CopyButton value="ghi789" key="3" />);
    await user.click(screen.getByRole("button", { name: "Copy" }));
    expect(
      screen.getByRole("button", { name: "Copy failed" })
    ).toBeInTheDocument();
  });

  it("Disclosure toggles with click, Enter, and Space", async () => {
    const user = userEvent.setup();
    render(
      <Disclosure label="Details">
        <p>Hidden content</p>
      </Disclosure>
    );

    const trigger = screen.getByRole("button", { name: "Details" });
    const panelId = trigger.getAttribute("aria-controls")!;
    const region = document.getElementById(panelId)!;

    expect(trigger).toHaveAttribute("aria-expanded", "false");
    expect(region).toHaveAttribute("hidden");

    await user.click(trigger);
    expect(trigger).toHaveAttribute("aria-expanded", "true");
    expect(region).not.toHaveAttribute("hidden");

    trigger.focus();
    await user.keyboard("{Enter}");
    expect(trigger).toHaveAttribute("aria-expanded", "false");

    await user.keyboard(" ");
    expect(trigger).toHaveAttribute("aria-expanded", "true");
  });

  it("ThemeToggle updates data-theme, persists, and survives localStorage errors", async () => {
    const user = userEvent.setup();
    render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>
    );

    await user.click(screen.getByRole("button", { name: "Dark theme" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(window.localStorage.getItem("origintrace-theme")).toBe("dark");

    await user.click(screen.getByRole("button", { name: "System theme" }));
    expect(document.documentElement.getAttribute("data-theme")).toBeNull();

    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("QuotaExceeded");
    });
    await user.click(screen.getByRole("button", { name: "Light theme" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });
});
