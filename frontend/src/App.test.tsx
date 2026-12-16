import { render, screen, fireEvent } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "./App";
import { formatBytes, formatDuration, detectFlagCode } from "./lib/format";
import { ModalDialog } from "./components/ModalDialog";

describe("BetterPWDTT formatting helpers", () => {
  it("formats bytes and durations cleanly", () => {
    expect(formatBytes(0)).toBe("0 Б");
    expect(formatBytes(2048)).toBe("2.0 КБ");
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
      <ModalDialog open={true} onClose={onClose} title="Тест">
        <p>Содержимое окна</p>
      </ModalDialog>,
    );
    const dlg = document.querySelector("dialog");
    expect(dlg).toBeTruthy();
    expect(dlg?.hasAttribute("open")).toBe(true);
    expect(dlg?.getAttribute("role")).toBeNull();
    expect(dlg?.getAttribute("aria-modal")).toBeNull();
    expect(screen.getByRole("heading", { level: 1, name: "Тест" })).toBeInTheDocument();
  });
});

describe("App navigation & constraints", () => {
  it("renders Connect view and navigates across all sections", () => {
    render(<App />);
    expect(screen.getByRole("button", { name: "Подключить" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Маршрутизация" }));
    expect(
      screen.getByText(/без \.exe перехвата/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Настройки" }));
    expect(screen.getByText(/Отключено по умолчанию/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Диагностика" }));
    expect(screen.getByRole("tab", { name: /NetDiag/i })).toHaveAttribute("aria-selected", "true");
  });
});
