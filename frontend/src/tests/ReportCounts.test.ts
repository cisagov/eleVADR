import { describe, expect, it } from "vitest";
import { normalizeElevadrReport } from "../app/utils/reportCompatibility";
import {
  countUniqueConnections,
  reportLimit,
  uniqueConnectionCount,
  uniqueConnectionsCountedFromLimitedList,
} from "../app/utils/reportCounts";
import type { ElevadrReport } from "../app/types/Report";
import { createMockReport } from "./reportFactory";

type Rows = ElevadrReport["modules"]["connection_success_panel"]["connections"];

const row = (
  src: string | null,
  dst: string | null,
  extra: Record<string, unknown> = {},
) =>
  ({
    "src_endpoint.ip": src,
    "dst_endpoint.ip": dst,
    "connection_info.protocol_name": "tcp",
    success: true,
    ...extra,
  }) as unknown as Rows[number];

function withLimits(
  report: ElevadrReport,
  limits: Record<string, { total: number; listed: number }>,
): ElevadrReport {
  return {
    ...report,
    arch_insights: {
      ...report.arch_insights,
      analysis_provenance: { report_limits: limits },
    },
  };
}

describe("unique connections", () => {
  it("counts a host pair once in either direction, and once per protocol", () => {
    const rows = [
      row("10.0.0.1", "10.0.0.2"),
      row("10.0.0.2", "10.0.0.1"),
      row("10.0.0.1", "10.0.0.2", { "connection_info.protocol_name": "udp" }),
      row("10.0.0.1", "10.0.0.3"),
      row(null, "10.0.0.2"),
    ];
    expect(countUniqueConnections(rows)).toBe(3);
  });

  it("falls back to the service name, then the port, when there is no protocol", () => {
    const none = { "connection_info.protocol_name": null };
    const rows = [
      row("a", "b", { ...none, "service.name": "dns" }),
      row("a", "b", { ...none, "service.name": "dns" }),
      row("a", "b", { ...none, "dst_endpoint.port": 4444 }),
      row("a", "b", { ...none }),
    ];
    expect(countUniqueConnections(rows)).toBe(3);
  });

  it("uses the capture-wide total from the report when there is one", () => {
    const report = createMockReport();
    report.modules.connection_success_panel.connections = [row("a", "b")];
    report.modules.connection_success_panel.summary.unique_connection_count = 500;
    expect(uniqueConnectionCount(report)).toBe(500);
  });

  it("counts the listed rows when the report has no total (older reports)", () => {
    const report = createMockReport();
    report.modules.connection_success_panel.connections = [
      row("a", "b"),
      row("a", "c"),
    ];
    expect(uniqueConnectionCount(report)).toBe(2);
  });

  it("ignores a total that is not a usable number", () => {
    const report = createMockReport();
    report.modules.connection_success_panel.connections = [row("a", "b")];
    (
      report.modules.connection_success_panel.summary as unknown as Record<
        string,
        unknown
      >
    ).unique_connection_count = "many";
    expect(uniqueConnectionCount(report)).toBe(1);
  });

  it("only flags an undercount when the total is missing and the list was limited", () => {
    const limited = withLimits(createMockReport(), {
      connections: { total: 900, listed: 3 },
    });
    expect(uniqueConnectionsCountedFromLimitedList(limited)).toBe(true);
    limited.modules.connection_success_panel.summary.unique_connection_count = 214;
    expect(uniqueConnectionsCountedFromLimitedList(limited)).toBe(false);
    expect(uniqueConnectionsCountedFromLimitedList(createMockReport())).toBe(
      false,
    );
  });
});

describe("report limits", () => {
  it("reads limited lists and ignores anything malformed", () => {
    const report = withLimits(createMockReport(), {
      findings: { total: 352644, listed: 57 },
      broken: { total: NaN, listed: 1 },
    });
    expect(reportLimit(report, "findings")).toEqual({
      total: 352644,
      listed: 57,
    });
    expect(reportLimit(report, "broken")).toBeNull();
    expect(reportLimit(report, "devices")).toBeNull();
    expect(reportLimit(createMockReport(), "findings")).toBeNull();
  });
});

describe("loading a report", () => {
  it("keeps the capture-wide unique connection total", () => {
    const report = createMockReport();
    report.modules.connection_success_panel.summary.unique_connection_count = 214;
    const loaded = normalizeElevadrReport(
      JSON.parse(JSON.stringify(report)),
    ).report;
    expect(
      loaded.modules.connection_success_panel.summary.unique_connection_count,
    ).toBe(214);
    const without = normalizeElevadrReport(
      JSON.parse(JSON.stringify(createMockReport())),
    ).report;
    expect(
      "unique_connection_count" in
        without.modules.connection_success_panel.summary,
    ).toBe(false);
  });

  // Older builds listed unnamed services under "known" and counted them again as "unknown".
  const olderBuild = () => {
    const report = createMockReport();
    report.modules.service_panel = {
      num_known_services: 4,
      num_ot_services: 1,
      num_risky_services: 1,
      num_unknown_services: 2,
    };
    report.modules.service_count_panel = {
      service_count: 987654, // total connection observations, not services
      service_connections_count: {
        known_services: [
          { name: "http", port: 80, count: 12 },
          { name: "modbus", port: 502, count: 4 },
          { name: "tcp/4444", port: 4444, count: 7 },
          { name: "tcp/4444", port: 4444, count: 3 },
          { name: "udp/5353", port: 5353, count: 1 },
        ],
        unknown_services: {},
      },
    };
    return JSON.parse(JSON.stringify(report));
  };

  it("moves unnamed services out of 'known' so the groups add up to the distinct total", () => {
    const { modules } = normalizeElevadrReport(olderBuild()).report;
    const grouped = modules.service_count_panel.service_connections_count;
    expect(grouped.known_services.map((s) => s.name)).toEqual([
      "http",
      "modbus",
    ]);
    expect(grouped.unknown_services).toEqual({ "tcp/4444": 10, "udp/5353": 1 });
    expect(modules.service_panel.num_known_services).toBe(2);
    expect(modules.service_panel.num_unknown_services).toBe(2);
    expect(modules.service_count_panel.service_count).toBe(4);
    expect(
      modules.service_panel.num_known_services +
        modules.service_panel.num_unknown_services,
    ).toBe(4);
  });

  it("is idempotent, and leaves the current layout alone", () => {
    const once = normalizeElevadrReport(olderBuild()).report;
    const twice = normalizeElevadrReport(
      JSON.parse(JSON.stringify(once)),
    ).report;
    expect(twice.modules.service_count_panel).toEqual(
      once.modules.service_count_panel,
    );
    expect(twice.modules.service_panel).toEqual(once.modules.service_panel);

    const current = createMockReport(); // unknown services already in their own group
    const loaded = normalizeElevadrReport(
      JSON.parse(JSON.stringify(current)),
    ).report;
    expect(loaded.modules.service_count_panel).toEqual(
      current.modules.service_count_panel,
    );
    expect(loaded.modules.service_panel).toEqual(current.modules.service_panel);
  });
});
