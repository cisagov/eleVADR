import React from "react";
import { fireEvent, render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom";
import { describe, expect, it, vi } from "vitest";
import App from "../app/App";
import { deriveFindings } from "../app/components/FindingsPanel/FindingsPanel";
import type { ElevadrReport } from "../app/types/Report";
import { createMockReport } from "./reportFactory";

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

// A report like one from a very large capture: only a few connections are listed, the totals cover the capture.
function limitedReport(uniqueTotal?: number): ElevadrReport {
  const report = createMockReport();
  const conn = (dst: string) => ({
    "src_endpoint.ip": "10.0.0.1",
    "dst_endpoint.ip": dst,
    "connection_info.protocol_name": "tcp",
    "service.name": "http",
    success: true,
  });
  report.modules.connection_success_panel.connections = [
    conn("10.0.0.2"),
    conn("10.0.0.3"),
    conn("10.0.0.4"),
  ] as never;
  if (uniqueTotal !== undefined)
    report.modules.connection_success_panel.summary.unique_connection_count =
      uniqueTotal;
  report.modules.service_panel = {
    num_known_services: 2,
    num_ot_services: 1,
    num_risky_services: 1,
    num_unknown_services: 5,
  };
  report.arch_insights = {
    detector_findings: [
      {
        module_id: "m",
        severity: "high",
        title: "One",
        summary: "s",
        devices: ["10.0.0.1"],
        services: ["modbus"],
        connection_pairs: [],
        flows: [],
        tags: [],
      },
    ],
    analysis_provenance: {
      report_limits: {
        connections: { total: 943626, listed: 3 },
        findings: { total: 352644, listed: 1 },
      },
    },
  };
  return report;
}

async function open(report: ElevadrReport) {
  render(<App />);
  const input = await screen.findByLabelText("Open PCAP or JSON report");
  fireEvent.change(input, {
    target: {
      files: [
        new File([JSON.stringify(report)], "report.json", {
          type: "application/json",
        }),
      ],
    },
  });
  return screen.findByRole("navigation", { name: "Report sections" });
}

const badge = (nav: HTMLElement, label: string) =>
  within(nav).getByRole("button", { name: new RegExp(`^${label}\\d`) })
    .textContent;

function cardValue(label: string): string | null {
  for (const copy of Array.from(
    document.querySelectorAll(".summary-unified-copy"),
  )) {
    if (copy.querySelector("span")?.textContent === label)
      return copy.querySelector("strong")?.textContent ?? null;
  }
  return null;
}

describe("counts are consistent and cover the whole capture", () => {
  it("uses the capture-wide connection total, not the 3 listed rows", async () => {
    const nav = await open(limitedReport(214000));
    expect(badge(nav, "Connections")).toBe(
      "Connections214,000".replace(",", ""),
    ); // badge prints plain digits
    expect(badge(nav, "Topology")).toBe("Topology214000");
    expect(cardValue("Connections")).toBe("214,000");
    expect(screen.queryByText(/Counted from the/)).not.toBeInTheDocument();
  });

  it("says so when an older report only allows counting the listed rows", async () => {
    const nav = await open(limitedReport());
    expect(badge(nav, "Connections")).toBe("Connections3");
    expect(cardValue("Connections")).toBe("3");
    expect(
      screen.getByText("Counted from the 3 listed of 943,626 connections"),
    ).toBeInTheDocument();
  });

  it("does not count unanswered probe ports as services, and says how many there are", async () => {
    const report = limitedReport(10);
    report.modules.service_count_panel.service_connections_count.unanswered_probe_services =
      { "tcp/1433": 4, "tcp/22": 2 };
    await open(report);
    expect(cardValue("Services")).toBe("7"); // 2 known + 5 unknown, the 2 probed ports are not added
    expect(
      screen.getByText(/Not counted: 2 TCP port\(s\) with no reply/),
    ).toBeInTheDocument();
  });

  it("shows no probe note when every port answered", async () => {
    await open(limitedReport(10));
    expect(screen.queryByText(/Not counted:/)).not.toBeInTheDocument();
  });

  it("shows the same findings number in the sidebar and the overview, and how many were detected", async () => {
    const report = limitedReport(10);
    const expected = String(deriveFindings(report).length);
    const nav = await open(report);
    expect(badge(nav, "Findings")).toBe(`Findings${expected}`);
    expect(cardValue("Findings")).toBe(expected);
    expect(
      screen.getByText("1 of 352,644 detector findings listed"),
    ).toBeInTheDocument();
  });

  it("services badge is the distinct total (known + unknown)", async () => {
    const nav = await open(limitedReport(10));
    expect(badge(nav, "Services")).toBe("Services7");
    expect(cardValue("Services")).toBe("7");
  });
});

describe("devices that were never seen in the capture", () => {
  it("explains how many come only from the Detection Context asset list", async () => {
    const report = limitedReport(10);
    report.modules.device_panel = {
      ...report.modules.device_panel,
      hosts: 10135,
      observed_hosts: 4200,
      inventory_only_hosts: 5935,
    };
    await open(report);
    expect(cardValue("Devices")).toBe("10,135");
    expect(
      screen.getByText(/5,935 have no connections in this capture/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /4,200 seen in this capture's connections, 5,935 only in the Detection Context asset list/,
      ),
    ).toBeInTheDocument();
  });

  it("stays quiet when every device was seen", async () => {
    const report = limitedReport(10);
    report.modules.device_panel = {
      ...report.modules.device_panel,
      hosts: 12,
      observed_hosts: 12,
      inventory_only_hosts: 0,
    };
    await open(report);
    expect(
      screen.queryByText(/have no connections in this capture/),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(/devices observed across OT, IT, and network/),
    ).toBeInTheDocument();
  });
});
