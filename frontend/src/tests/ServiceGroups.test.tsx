import React from "react";
import { render, screen, within } from "@testing-library/react";
import "@testing-library/jest-dom";
import { describe, expect, it, vi } from "vitest";
import ServiceInventoryPanel from "../app/components/ServiceInventoryPanel";
import {
  allServices,
  findService,
  unansweredProbeServices,
  unnamedServicePort,
} from "../app/utils/serviceGroups";
import { normalizeElevadrReport } from "../app/utils/reportCompatibility";
import { createMockReport } from "./reportFactory";

function reportWithUnnamedServices() {
  const report = createMockReport();
  report.modules.service_count_panel = {
    service_count: 4,
    service_connections_count: {
      known_services: [
        { name: "dns", port: 53, count: 5 },
        { name: "ntp", port: 123, count: 2 },
      ],
      unknown_services: { "tcp/502": 50, "udp/5353": 7, unknown: 1 },
    },
  };
  return report;
}

describe("unnamed services", () => {
  it("recovers the port from a name like tcp/502", () => {
    expect(unnamedServicePort("tcp/502")).toBe(502);
    expect(unnamedServicePort("udp/5353")).toBe(5353);
    expect(unnamedServicePort("unknown")).toBeNull();
    expect(unnamedServicePort("tcp")).toBeNull();
    expect(unnamedServicePort("tcp/abc")).toBeNull();
  });

  it("lists named and unnamed services together, e.g. for the activity chart", () => {
    const all = allServices(reportWithUnnamedServices());
    expect(all.map((s) => s.name)).toEqual([
      "dns",
      "ntp",
      "tcp/502",
      "udp/5353",
      "unknown",
    ]);
    const top = [...all].sort((a, b) => b.count - a.count)[0];
    expect(top).toEqual({ name: "tcp/502", port: 502, count: 50 });
  });

  it("finds a service in either group, so the drawer keeps its connection count", () => {
    const report = reportWithUnnamedServices();
    expect(findService(report, "dns")).toEqual({
      name: "dns",
      port: 53,
      count: 5,
    });
    expect(findService(report, "tcp/502")).toEqual({
      name: "tcp/502",
      port: 502,
      count: 50,
    });
    expect(findService(report, "nothing")).toBeUndefined();
    expect(findService(report, "constructor")).toBeUndefined(); // inherited property names are not services
  });

  it("shows the port for unnamed services in the inventory, marked unclassified", () => {
    const report = reportWithUnnamedServices();
    render(
      <ServiceInventoryPanel
        serviceCount={report.modules.service_count_panel}
        otServices={[]}
        implicatedCount={0}
        filters={[]}
        onFilter={vi.fn()}
        onSelect={vi.fn()}
      />,
    );
    const row = screen.getByText("tcp/502").closest("tr")!;
    expect(within(row).getByText("502")).toBeInTheDocument();
    // unnamed services have their own "Other / Unclassified" table, apart from the named ones
    expect(screen.getAllByText("Other / Unclassified").length).toBeGreaterThan(
      0,
    );
    expect(screen.getByText("tcp/502").closest("table")).not.toBe(
      screen.getByText("dns").closest("table"),
    );
  });
});

describe("device counts survive loading", () => {
  it("keeps the observed and asset-list-only host counts", () => {
    const report = createMockReport();
    report.modules.device_panel = {
      ...report.modules.device_panel,
      hosts: 6,
      observed_hosts: 3,
      inventory_only_hosts: 3,
    };
    const loaded = normalizeElevadrReport(
      JSON.parse(JSON.stringify(report)),
    ).report;
    expect(loaded.modules.device_panel.observed_hosts).toBe(3);
    expect(loaded.modules.device_panel.inventory_only_hosts).toBe(3);
    const older = normalizeElevadrReport(
      JSON.parse(JSON.stringify(createMockReport())),
    ).report;
    expect("inventory_only_hosts" in older.modules.device_panel).toBe(false);
  });
});

describe("ports that only received unanswered attempts", () => {
  function reportWithProbes() {
    const report = reportWithUnnamedServices();
    report.modules.service_count_panel.service_connections_count.unanswered_probe_services =
      { "tcp/1433": 4, "tcp/22": 2, "tcp/8080": 4 };
    return report;
  }

  it("lists them apart from the services, busiest first", () => {
    const report = reportWithProbes();
    expect(unansweredProbeServices(report).map((s) => s.name)).toEqual([
      "tcp/1433",
      "tcp/8080",
      "tcp/22",
    ]);
    expect(allServices(report).map((s) => s.name)).not.toContain("tcp/1433");
    expect(unansweredProbeServices(reportWithUnnamedServices())).toEqual([]);
  });

  it("can still open one from a finding", () => {
    expect(findService(reportWithProbes(), "tcp/1433")).toEqual({
      name: "tcp/1433",
      port: 1433,
      count: 4,
    });
  });

  it("survives loading, and is absent when the report has none", () => {
    const grouped = (r: ReturnType<typeof reportWithProbes>) =>
      normalizeElevadrReport(JSON.parse(JSON.stringify(r))).report.modules
        .service_count_panel.service_connections_count;
    expect(grouped(reportWithProbes()).unanswered_probe_services).toEqual({
      "tcp/1433": 4,
      "tcp/22": 2,
      "tcp/8080": 4,
    });
    expect(
      grouped(reportWithUnnamedServices() as never).unanswered_probe_services,
    ).toBeUndefined();
  });

  it("shows them in a collapsed list under the inventory, not in the service tables", () => {
    const report = reportWithProbes();
    render(
      <ServiceInventoryPanel
        serviceCount={report.modules.service_count_panel}
        otServices={[]}
        implicatedCount={0}
        filters={[]}
        onFilter={vi.fn()}
        onSelect={vi.fn()}
      />,
    );
    expect(
      screen.getByText(/Unanswered probes: 3 TCP port\(s\), 10 attempts/),
    ).toBeInTheDocument();
    const probeTable = screen.getByText("tcp/1433").closest("table")!;
    expect(probeTable.closest("details")).not.toBeNull();
    expect(screen.getByText("tcp/502").closest("details")).toBeNull();
  });

  it("shows no probe list when there are none", () => {
    const report = reportWithUnnamedServices();
    render(
      <ServiceInventoryPanel
        serviceCount={report.modules.service_count_panel}
        otServices={[]}
        implicatedCount={0}
      />,
    );
    expect(screen.queryByText(/Unanswered probes/)).not.toBeInTheDocument();
  });
});

describe("a service with no port, such as an ICMP message", () => {
  function reportWithIcmp() {
    const report = createMockReport();
    report.modules.service_count_panel = {
      service_count: 2,
      service_connections_count: {
        known_services: [
          { name: "icmp/timestamp-request", port: null, count: 42 },
          { name: "dns", port: 53, count: 5 },
        ],
        unknown_services: {},
      },
    };
    return report;
  }

  it("is listed with its count and a dash for the port, and offers no port filter", () => {
    const report = reportWithIcmp();
    render(
      <ServiceInventoryPanel
        serviceCount={report.modules.service_count_panel}
        otServices={[]}
        implicatedCount={0}
        filters={[]}
        onFilter={vi.fn()}
        onSelect={vi.fn()}
      />,
    );
    const row = screen.getByText("icmp/timestamp-request").closest("tr")!;
    expect(within(row).getByText("42")).toBeInTheDocument();
    expect(within(row).getByText("—")).toBeInTheDocument();
    expect(
      within(row).queryByRole("button", { name: /by this port/i }),
    ).toBeNull();
    const dns = screen.getByText("dns").closest("tr")!;
    expect(within(dns).getByText("53")).toBeInTheDocument();
    // the check above is meaningful: a real port does get a filter button
    expect(
      within(dns).getByRole("button", { name: /by this port/i }),
    ).toBeInTheDocument();
  });

  it("keeps the service in the shared list with no port", () => {
    const entry = allServices(reportWithIcmp()).find(
      (service) => service.name === "icmp/timestamp-request",
    );
    expect(entry).toEqual({
      name: "icmp/timestamp-request",
      port: null,
      count: 42,
    });
    expect(
      findService(reportWithIcmp(), "icmp/timestamp-request")?.port,
    ).toBeNull();
  });
});
