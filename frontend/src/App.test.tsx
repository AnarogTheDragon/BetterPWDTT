import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { formatBytes, formatDuration, detectFlagCode } from "./lib/format";
import { ModalDialog } from "./components/ModalDialog";

describe("BetterPWDTT formatting helpers", () => {
  it("formats bytes and durations cleanly in English default and Russian", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(2048, "ru")).toBe("2.0 КБ");
    expect(formatDuration(1000, 4661)).toBe("01:01:01");
  });

  it("detects country flag codes from profile names", () => {
    expect(detectFlagCode("Frankfurt #1")).toBe("de");
    expect(detectFlagCode("Netherlands-02")).toBe("nl");
    expect(detectFlagCode("Custom Server")).toBe("");
  });
});

describe("ModalDialog accessibility", () => {
  it("renders native <dialog> without redundant role=dialog or aria-modal", () => {
    const onClose = vi.fn();
    render(
      <ModalDialog open={true} onClose={onClose} title="Test Modal">
        <p>Modal content</p>
      </ModalDialog>,
    );
    const dlg = document.querySelector("dialog");
    expect(dlg).toBeTruthy();
    expect(dlg?.hasAttribute("open")).toBe(true);
    expect(dlg?.getAttribute("role")).toBeNull();
    expect(dlg?.getAttribute("aria-modal")).toBeNull();
    expect(screen.getByRole("heading", { level: 1, name: "Test Modal" })).toBeInTheDocument();
  });
});

describe("App English default, explanations & settings validation", () => {
  it("renders all main sections in English by default with zero hardcoded Russian", () => {
    const { container } = render(<App />);
    expect(screen.getAllByRole("button", { name: "Connect" }).length).toBeGreaterThanOrEqual(2);
    expect(/[А-Яа-яЁё]/.test(container.textContent || "")).toBe(false);

    for (const navLabel of ["Profiles", "Servers & Deploy", "Diagnostics", "Split Routing", "Logs"]) {
      fireEvent.click(screen.getByRole("button", { name: navLabel }));
      expect(/[А-Яа-яЁё]/.test(container.textContent || "")).toBe(false);
    }

    fireEvent.click(screen.getByRole("button", { name: "Diagnostics" }));
    expect(screen.getByRole("tab", { name: /Full NetDiag/i })).toHaveAttribute(
      "aria-selected",
      "true",
    );
  });

  it("renders descriptive settings explanations and catches invalid inputs", () => {
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "Settings" }));

    expect(screen.getByText(/^Disabled by default$/i)).toBeInTheDocument();
    expect(screen.getByText("AnarogTheDragon/BetterPWDTT")).toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/not configured/i)).toBeNull();
    expect(screen.getByText(/Current version:/i)).toBeInTheDocument();
    expect(screen.getByText(/Latest version on GitHub:/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Check Now/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Open GitHub Page/i })).toBeInTheDocument();
    expect(screen.getByText(/Parallel TURN streams/i)).toBeInTheDocument();
    expect(screen.getByText(/Disguises VPN packets as WebRTC/i)).toBeInTheDocument();

    const workersInput = screen.getByLabelText(/Minimum Workers/i);
    fireEvent.change(workersInput, { target: { value: "500" } });
    fireEvent.blur(workersInput);
    expect(workersInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText(/Workers must be an integer between 1 and 64/i)).toBeInTheDocument();

    const socksInput = screen.getByLabelText(/SOCKS5 Listen Address/i);
    fireEvent.change(socksInput, { target: { value: "invalid" } });
    fireEvent.blur(socksInput);
    expect(socksInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText(/Enter a valid host:port address/i)).toBeInTheDocument();
  });
});
