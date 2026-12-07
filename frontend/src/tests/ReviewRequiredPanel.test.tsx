import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import "@testing-library/jest-dom";
import ReviewRequiredPanel, {
  observedOtProtocols,
  reportLimitSummary,
} from "../app/components/ReviewRequiredPanel/ReviewRequiredPanel";
import { createMockReport } from "./reportFactory";

function conn(src: string, dst: string, service: string, port: number) {
  return {
    "src_endpoint.ip": src,
    "dst_endpoint.ip": dst,
    "dst_endpoint.port": port,
    "service.name": service,
    "connection_info.protocol_name": "udp",
    state: "SF",
    success: true,
  };
}

function reportWithBacnet() {
  const report = createMockReport();
  report.modules.service_count_panel.service_connections_count.known_services = [
    { name: "bacnet", port: 47808, count: 12 },
    { name: "modbus", port: 502, count: 4 },
    { name: "http", port: 80, count: 99 },
  ];
  report.modules.connection_success_panel.connections = [
    conn("10.0.0.5", "10.0.0.50", "bacnet", 47808),
    conn("10.0.0.6", "10.0.0.50", "bacnet", 47808),
    conn("10.0.0.5", "10.0.0.9", "modbus", 502),
    conn("10.0.0.5", "10.0.0.7", "http", 80),
  ] as never;
  return report;
}

describe("review required panel", () => {
  it("lists only OT/ICS protocols, with connection and host counts", () => {
    const rows = observedOtProtocols(reportWithBacnet());
    expect(rows.map((r) => r.name)).toEqual(["bacnet", "modbus"]);
    const bacnet = rows.find((r) => r.name === "bacnet")!;
    expect(bacnet.connections).toBe(12);
    expect(bacnet.hosts).toBe(3);
    expect(bacnet.ports).toEqual([47808]);
  });

  it("asks whether each observed protocol was expected, in a short bar, and states it is not a verdict", () => {
    render(<ReviewRequiredPanel report={reportWithBacnet()} />);
    expect(screen.getByText(/a starting point, not a verdict/i)).toBeInTheDocument();
    expect(screen.getByText(/OT\/ICS protocols seen: was each expected\?/)).toBeInTheDocument();
    expect(screen.getByText("bacnet")).toBeInTheDocument();
    expect(screen.getByText(/12 connections · 3 hosts · port 47808/)).toBeInTheDocument();
    expect(screen.getByText("modbus")).toBeInTheDocument();
    expect(screen.getByText(/4 connections · 2 hosts · port 502/)).toBeInTheDocument();
    expect(screen.getByText("Detector findings")).toBeInTheDocument();
  });

  it("is brief: the whole section stays under 60 words", () => {
    const { container } = render(<ReviewRequiredPanel report={reportWithBacnet()} />);
    const words = (container.textContent || "").trim().split(/\s+/).length;
    expect(words).toBeLessThan(60);
  });

  it("shows the no-relevant-traffic count only when the report has coverage data", () => {
    const withCoverage = reportWithBacnet();
    withCoverage.arch_insights = {
      ...withCoverage.arch_insights,
      coverage_summary: { modules_completed: 3, sufficient_inputs_over_completed: "2/3", fired_over_completed: "1/3" },
      detector_results: [{ module_id: "x", coverage: { status: "insufficient_inputs", inputs_missing: ["ssl"] } }],
    };
    const { unmount } = render(<ReviewRequiredPanel report={withCoverage} />);
    expect(screen.getByText("Selected modules with no relevant traffic")).toBeInTheDocument();
    unmount();
    render(<ReviewRequiredPanel report={reportWithBacnet()} />);
    expect(screen.queryByText("Selected modules with no relevant traffic")).not.toBeInTheDocument();
  });

  it("still prompts review, and flags a possible capture gap, when no OT protocol was seen", () => {
    const report = createMockReport();
    report.modules.service_count_panel.service_connections_count.known_services = [];
    report.modules.connection_success_panel.connections = [] as never;
    render(<ReviewRequiredPanel report={report} />);
    expect(screen.getByText(/None identified/)).toBeInTheDocument();
    expect(screen.getByText(/check the capture point/)).toBeInTheDocument();
  });

  it("says so when the report limited its long lists, and stays silent otherwise", () => {
    const plain = reportWithBacnet();
    expect(reportLimitSummary(plain)).toEqual([]);
    render(<ReviewRequiredPanel report={plain} />);
    expect(screen.queryByText(/some lists show only the most relevant entries/)).not.toBeInTheDocument();

    const limited = reportWithBacnet();
    limited.arch_insights = {
      ...limited.arch_insights,
      analysis_provenance: {
        report_limits: {
          connections: { total: 186742, listed: 20000 },
          devices: { total: 90001, listed: 5000 },
          outbound_paths: { total: 10, listed: 10 },
        },
      },
    };
    expect(reportLimitSummary(limited)).toEqual(["20,000 of 186,742 connections", "5,000 of 90,001 hosts"]);
    const { container } = render(<ReviewRequiredPanel report={limited} />);
    expect(container.textContent).toContain("20,000 of 186,742 connections · 5,000 of 90,001 hosts");
    expect(container.textContent).toContain("Totals, counts and detector results cover the whole capture");
  });
});
