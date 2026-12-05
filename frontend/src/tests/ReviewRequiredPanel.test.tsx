import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import "@testing-library/jest-dom";
import ReviewRequiredPanel, {
  observedOtProtocols,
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

  it("asks the user whether each observed protocol was expected and states it is not a verdict", () => {
    render(<ReviewRequiredPanel report={reportWithBacnet()} />);
    expect(screen.getByText(/this report is a starting point, not a verdict/i)).toBeInTheDocument();
    expect(screen.getByText(/They\s+are not a security score/i)).toBeInTheDocument();
    expect(screen.getByText(/was each one expected\?/i)).toBeInTheDocument();
    expect(screen.getByText("bacnet")).toBeInTheDocument();
    expect(screen.getByText(/you do not use or did not expect/i)).toBeInTheDocument();
    expect(screen.getByText(/Enable any module you are even\s+remotely concerned about/i)).toBeInTheDocument();
  });

  it("still prompts review, and flags a possible capture gap, when no OT protocol was seen", () => {
    const report = createMockReport();
    report.modules.service_count_panel.service_connections_count.known_services = [];
    report.modules.connection_success_panel.connections = [] as never;
    render(<ReviewRequiredPanel report={report} />);
    expect(screen.getByText(/No OT\/ICS protocols were identified in this capture/)).toBeInTheDocument();
    expect(screen.getByText(/check the capture point/)).toBeInTheDocument();
  });
});
