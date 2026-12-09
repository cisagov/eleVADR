import React from "react";
import { render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { describe, expect, it, vi } from "vitest";
import FindingsPanel from "../app/components/FindingsPanel/FindingsPanel";
import { createMockReport } from "./reportFactory";

function reportWith(findings: Array<Record<string, unknown>>) {
  const base = createMockReport();
  return {
    ...base,
    arch_insights: {
      detector_findings: findings.map((finding, index) => ({
        severity: "medium",
        summary: `Summary ${index}`,
        devices: ["10.0.0.1"],
        services: [],
        connection_pairs: [],
        flows: [],
        tags: [],
        ...finding,
      })),
    },
  };
}

const renderPanel = (report: ReturnType<typeof reportWith>) =>
  render(
    <FindingsPanel
      report={report}
      filters={[]}
      onFilter={vi.fn()}
      onSelect={vi.fn()}
    />,
  );

describe("findings that depend on time in a capture with no timestamps", () => {
  it("marks them, and only them", () => {
    renderPanel(
      reportWith([
        {
          module_id: "tcp_reset_abort_surge",
          title: "Reset surge",
          timing_unreliable: true,
        },
        { module_id: "unknown_rogue_devices", title: "Unknown device" },
      ]),
    );
    const badges = screen.getAllByText(/Timing unreliable/);
    expect(badges).toHaveLength(1);
    expect(badges[0].closest("tr")).toHaveTextContent("Reset surge");
    expect(
      screen.getByText("Unknown device").closest("tr"),
    ).not.toHaveTextContent("Timing unreliable");
  });

  it("shows no badge when the report does not flag anything", () => {
    renderPanel(
      reportWith([
        { module_id: "tcp_reset_abort_surge", title: "Reset surge" },
      ]),
    );
    expect(screen.queryByText(/Timing unreliable/)).not.toBeInTheDocument();
  });
});
