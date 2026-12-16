import React from "react";
import { render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom";
import { describe, expect, it, vi } from "vitest";
import DevicesPanel from "../app/components/DevicesPanel/DevicesPanel";
import {
  deriveFindings,
  MAX_RISK_FINDINGS_PER_CATEGORY,
} from "../app/components/FindingsPanel/FindingsPanel";
import { reportLimitSummary } from "../app/components/ReviewRequiredPanel/ReviewRequiredPanel";
import {
  MAX_DEVICE_SERVICE_NAMES,
  normalizeElevadrReport,
} from "../app/utils/reportCompatibility";
import type { Device, ElevadrReport } from "../app/types/Report";
import { createMockReport } from "./reportFactory";

const ports = (count: number) =>
  Array.from({ length: count }, (_value, index) => `tcp/${index + 1}`);

function device(overrides: Partial<Device>): Device {
  return {
    manufacturer: null,
    ip_addresses: ["10.50.1.10"],
    subnets: [],
    incoming_services: [],
    sent_services: [],
    ...overrides,
  };
}

function reportWith(devices: Device[]): ElevadrReport {
  const report = createMockReport();
  report.modules.it_devices = devices;
  report.modules.ot_devices = [];
  report.modules.edge_devices = [];
  return JSON.parse(JSON.stringify(report));
}

describe("loading a report whose devices list tens of thousands of services", () => {
  it("cuts each list to the cap, keeping named services first, and keeps the count", () => {
    const names = [...ports(65_000), "modbus", "ssh", "dns"];
    const loaded = normalizeElevadrReport(
      reportWith([
        device({ incoming_services: names, sent_services: ["ssh"] }),
      ]),
    );
    const [one] = loaded.report.modules.it_devices;
    expect(one.incoming_services).toHaveLength(MAX_DEVICE_SERVICE_NAMES);
    expect(one.incoming_services?.slice(0, 3)).toEqual([
      "modbus",
      "ssh",
      "dns",
    ]);
    expect(one.incoming_services_total).toBe(65_003);
    expect(one.sent_services).toEqual(["ssh"]);
    expect(one.sent_services_total).toBeUndefined();
    expect(loaded.warnings.join(" ")).toMatch(
      /1 device service list was cut to 500 names/,
    );
  });

  it("leaves a report alone when no list is long, and keeps a total the report already carries", () => {
    const small = normalizeElevadrReport(
      reportWith([device({ incoming_services: ["modbus", "tcp/4444"] })]),
    );
    expect(small.report.modules.it_devices[0].incoming_services).toEqual([
      "modbus",
      "tcp/4444",
    ]);
    expect(small.warnings.join(" ")).not.toMatch(/cut to/);
    const carried = normalizeElevadrReport(
      reportWith([
        device({
          incoming_services: ports(MAX_DEVICE_SERVICE_NAMES + 10),
          incoming_services_total: 90_000,
        }),
      ]),
    );
    expect(carried.report.modules.it_devices[0].incoming_services_total).toBe(
      90_000,
    );
  });

  it("covers every kind of device", () => {
    const report = reportWith([]);
    const long = ports(MAX_DEVICE_SERVICE_NAMES + 1);
    report.modules.ot_devices = [device({ sent_services: long })];
    report.modules.edge_devices = [device({ incoming_services: long })];
    const loaded = normalizeElevadrReport(report).report.modules;
    expect(loaded.ot_devices[0].sent_services).toHaveLength(
      MAX_DEVICE_SERVICE_NAMES,
    );
    expect(loaded.edge_devices[0].incoming_services).toHaveLength(
      MAX_DEVICE_SERVICE_NAMES,
    );
  });

  it("is quick even for the report that used to run a browser out of memory", () => {
    const heavy = Array.from({ length: 6 }, (_v, index) =>
      device({
        ip_addresses: [`10.50.1.${index + 1}`],
        incoming_services: ports(65_000),
        sent_services: ports(65_000),
      }),
    );
    const report = reportWith(heavy);
    const started = performance.now();
    const loaded = normalizeElevadrReport(report).report;
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(
      loaded.modules.it_devices.every(
        (item) => item.incoming_services?.length === MAX_DEVICE_SERVICE_NAMES,
      ),
    ).toBe(true);
  });
});

describe("showing a device whose list was cut", () => {
  const renderPanel = (devices: Device[]) =>
    render(
      <DevicesPanel
        otDevices={[]}
        itDevices={devices}
        edgeDevices={[]}
        reportId="r1"
        filters={[]}
        onFilter={vi.fn()}
        onSelect={vi.fn()}
      />,
    );

  it("says how many more there were", () => {
    renderPanel([
      device({
        incoming_services: ports(MAX_DEVICE_SERVICE_NAMES),
        incoming_services_total: 65_000,
        sent_services: ["ssh"],
      }),
    ]);
    expect(screen.getByText(/and 64,500 more/)).toBeInTheDocument();
    const row = screen.getByText("ssh").closest("tr")!;
    expect(within(row).queryAllByText(/and [\d,]+ more/)).toHaveLength(1);
  });

  it("says nothing extra for a complete list, and lists each name once", () => {
    renderPanel([
      device({
        incoming_services: ["modbus", "modbus", "dns"],
        incoming_services_total: 2,
      }),
    ]);
    expect(screen.queryByText(/and [\d,]+ more/)).not.toBeInTheDocument();
    expect(screen.getAllByText("modbus")).toHaveLength(1);
  });
});

describe("what the Summary says about limited lists", () => {
  it("names the device service lists", () => {
    const report = createMockReport();
    report.arch_insights = {
      ...report.arch_insights,
      analysis_provenance: {
        report_limits: { device_services: { total: 390_701, listed: 3_000 } },
      },
    } as never;
    expect(reportLimitSummary(report)).toEqual([
      "3,000 of 390,701 service names listed on devices",
    ]);
  });
});

describe("service exposure entries made from a very long risk list", () => {
  const withRisk = (names: string[]) => {
    const report = createMockReport();
    report.arch_insights = {
      ...report.arch_insights,
      detector_findings: [],
    } as never;
    report.modules.service_risk_breakdown_panel = {
      risk_category_counts: { medium: names.length },
      risk_category_services: { medium: names },
    } as never;
    report.modules.suspicious_outbound_connections_panel = [];
    return report;
  };

  it("lists the first 200 and says how many more there were, instead of making tens of thousands of rows", () => {
    const derived = deriveFindings(withRisk(ports(64_000)));
    expect(derived).toHaveLength(MAX_RISK_FINDINGS_PER_CATEGORY + 1);
    const more = derived.find((finding) => finding.id === "risk:medium:more");
    expect(more?.title).toMatch(/63,800 more services not listed/);
    expect(more?.summary).toMatch(/64,000 services/);
  });

  it("is untouched for a normal list", () => {
    const derived = deriveFindings(withRisk(["modbus", "http"]));
    expect(derived.map((finding) => finding.id)).toEqual([
      "risk:medium:modbus",
      "risk:medium:http",
    ]);
  });
});
