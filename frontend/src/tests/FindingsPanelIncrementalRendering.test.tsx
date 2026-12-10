import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { describe, expect, it, vi } from "vitest";
import FindingsPanel from "../app/components/FindingsPanel/FindingsPanel";
import { createMockReport } from "./reportFactory";

const pivotRenders = vi.hoisted(() => ({ count: 0 }));

vi.mock("../app/components/PivotValue/PivotValue", async () => {
  const actual = await vi.importActual<
    typeof import("../app/components/PivotValue/PivotValue")
  >("../app/components/PivotValue/PivotValue");
  type Props = React.ComponentProps<typeof actual.default>;
  const Actual = actual.default;
  return {
    ...actual,
    default: function CountedPivotValue(props: Props) {
      pivotRenders.count += 1;
      return <Actual {...props} />;
    },
  };
});

function reportWithFindings(count: number) {
  const base = createMockReport();
  return {
    ...base,
    arch_insights: {
      detector_findings: Array.from({ length: count }, (_, index) => ({
        module_id: `module_${index}`,
        severity: index % 2 === 0 ? "high" : "low",
        title: `Finding number ${index}`,
        summary: `Summary ${index}`,
        confidence: "high",
        detection_basis: "protocol_log",
        devices: [`10.0.0.${index + 1}`, "10.0.1.1"],
        services: ["modbus"],
        connection_pairs: [
          {
            source: `10.0.0.${index + 1}`,
            destination: "10.0.1.1",
            port: 502,
            protocol: "modbus",
          },
        ],
        flows: [],
        tags: [],
      })),
    },
  };
}

function renderPanel(count: number) {
  return render(
    <FindingsPanel
      report={reportWithFindings(count)}
      filters={[]}
      onFilter={vi.fn()}
      onSelect={vi.fn()}
    />,
  );
}

describe("findings list rendering", () => {
  it("renders only newly revealed rows when 'Show more findings' is clicked", () => {
    renderPanel(60);
    const rowCount = () =>
      document.querySelectorAll(".findings-table tbody tr").length;
    expect(rowCount()).toBe(12);

    const before = pivotRenders.count;
    fireEvent.click(screen.getByRole("button", { name: "Show more findings" }));
    expect(rowCount()).toBe(32);

    // 20 new rows can render their pivots, but the original 12 must not
    // re-render (that was the O(n^2) slowdown). Each row has up to 2 pivots.
    const newRenders = pivotRenders.count - before;
    expect(newRenders).toBeGreaterThan(0);
    expect(newRenders).toBeLessThanOrEqual(20 * 2);
  });

  it("collapses back to the first page when a filter changes", () => {
    renderPanel(60);
    const rowCount = () =>
      document.querySelectorAll(".findings-table tbody tr").length;
    fireEvent.click(screen.getByRole("button", { name: "Show more findings" }));
    fireEvent.click(screen.getByRole("button", { name: "Show more findings" }));
    expect(rowCount()).toBe(52);

    fireEvent.change(screen.getByLabelText("Severity"), {
      target: { value: "high" },
    });
    expect(rowCount()).toBe(12);
    expect(screen.getByText(/Showing 12 of 30/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Search findings"), {
      target: { value: "Finding number 4" },
    });
    expect(rowCount()).toBeLessThanOrEqual(12);
  });
});
