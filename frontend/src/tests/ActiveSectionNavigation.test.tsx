import React from "react";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../app/App";
import { createActiveSectionStore } from "../app/hooks/useActiveSection";
import { createMockReport } from "./reportFactory";

const findingsRenders = vi.hoisted(() => ({ count: 0 }));

vi.mock("../app/components/FindingsPanel/FindingsPanel", async () => {
  const actual = await vi.importActual<
    typeof import("../app/components/FindingsPanel/FindingsPanel")
  >("../app/components/FindingsPanel/FindingsPanel");
  type Props = React.ComponentProps<typeof actual.default>;
  const Actual = actual.default;
  return {
    ...actual,
    default: function CountedFindingsPanel(props: Props) {
      findingsRenders.count += 1;
      return <Actual {...props} />;
    },
  };
});

vi.mock("../app/services/authService", () => ({
  AUTH_EXPIRED_EVENT: "elevadr-auth-expired",
  fetchAuthState: vi.fn().mockResolvedValue({
    authEnabled: false,
    user: { id: "", username: "", authenticated: false, role: "anonymous" },
  }),
  login: vi.fn(),
  logout: vi.fn(),
  authenticatedFetch: vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
    fetch(input, init),
  ),
}));

describe("active section store", () => {
  it("notifies subscribers only when the value changes and supports unsubscribe", () => {
    const store = createActiveSectionStore("overview");
    const listener = vi.fn();
    const unsubscribe = store.subscribe(listener);

    store.set("overview");
    expect(listener).not.toHaveBeenCalled();

    store.set("findings");
    expect(store.get()).toBe("findings");
    expect(listener).toHaveBeenCalledTimes(1);

    unsubscribe();
    store.set("devices");
    expect(listener).toHaveBeenCalledTimes(1);
  });
});

describe("report section navigation", () => {
  async function openReport() {
    render(<App />);
    const input = await screen.findByLabelText("Open PCAP or JSON report");
    fireEvent.change(input, {
      target: {
        files: [
          new File([JSON.stringify(createMockReport())], "report.json", {
            type: "application/json",
          }),
        ],
      },
    });
    return screen.findByRole("navigation", { name: "Report sections" });
  }

  it("updates the highlight, banner, URL and notes without re-rendering report panels", async () => {
    const nav = await openReport();
    const findingsButton = within(nav).getByRole("button", {
      name: /^Findings\d+$/,
    });
    const summaryButton = within(nav).getByRole("button", { name: "Summary" });
    expect(summaryButton).toHaveAttribute("aria-current", "location");

    const rendersBefore = findingsRenders.count;
    expect(rendersBefore).toBeGreaterThan(0);

    act(() => {
      fireEvent.click(findingsButton);
    });

    expect(findingsButton).toHaveAttribute("aria-current", "location");
    expect(summaryButton).not.toHaveAttribute("aria-current");
    const banner = document.querySelector(".report-current-section");
    expect(banner).toHaveTextContent("Findings");
    expect(new URL(window.location.href).searchParams.get("section")).toBe(
      "findings",
    );
    // Navigating must not re-render the report body (this was the slowdown).
    expect(findingsRenders.count).toBe(rendersBefore);

    // The notes dialog is attached to the section it was opened from.
    fireEvent.click(document.getElementById("report-notes-action")!);
    expect(
      await screen.findByRole("heading", { name: "Findings Notes" }),
    ).toBeInTheDocument();
  });
});
