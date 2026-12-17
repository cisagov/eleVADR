import React from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import "@testing-library/jest-dom";
import ReviewRequiredPanel, {
  contextMismatchNotice,
  observedOtProtocols,
  orientationNotice,
  portBasedOtHints,
  reportLimitSummary,
  unlistedFindingsNotice,
  timingNotice,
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
  report.modules.service_count_panel.service_connections_count.known_services =
    [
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
    expect(
      screen.getByText(/a starting point, not a verdict/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/OT\/ICS protocols seen: was each expected\?/),
    ).toBeInTheDocument();
    expect(screen.getByText("bacnet")).toBeInTheDocument();
    expect(
      screen.getByText(/12 connections · 3 hosts · port 47808/),
    ).toBeInTheDocument();
    expect(screen.getByText("modbus")).toBeInTheDocument();
    expect(
      screen.getByText(/4 connections · 2 hosts · port 502/),
    ).toBeInTheDocument();
    expect(screen.getByText("Detector findings")).toBeInTheDocument();
  });

  it("is brief: the whole section stays under 60 words", () => {
    const { container } = render(
      <ReviewRequiredPanel report={reportWithBacnet()} />,
    );
    const words = (container.textContent || "").trim().split(/\s+/).length;
    expect(words).toBeLessThan(60);
  });

  it("shows the no-relevant-traffic count only when the report has coverage data", () => {
    const withCoverage = reportWithBacnet();
    withCoverage.arch_insights = {
      ...withCoverage.arch_insights,
      coverage_summary: {
        modules_completed: 3,
        sufficient_inputs_over_completed: "2/3",
        fired_over_completed: "1/3",
      },
      detector_results: [
        {
          module_id: "x",
          coverage: { status: "insufficient_inputs", inputs_missing: ["ssl"] },
        },
      ],
    };
    const { unmount } = render(<ReviewRequiredPanel report={withCoverage} />);
    expect(
      screen.getByText("Selected modules with no relevant traffic"),
    ).toBeInTheDocument();
    unmount();
    render(<ReviewRequiredPanel report={reportWithBacnet()} />);
    expect(
      screen.queryByText("Selected modules with no relevant traffic"),
    ).not.toBeInTheDocument();
  });

  it("still prompts review, and flags a possible capture gap, when no OT protocol was seen", () => {
    const report = createMockReport();
    report.modules.service_count_panel.service_connections_count.known_services =
      [];
    report.modules.connection_success_panel.connections = [] as never;
    render(<ReviewRequiredPanel report={report} />);
    expect(screen.getByText(/None identified/)).toBeInTheDocument();
    expect(screen.getByText(/check the capture point/)).toBeInTheDocument();
  });

  it("says so when the report limited its long lists, and stays silent otherwise", () => {
    const plain = reportWithBacnet();
    expect(reportLimitSummary(plain)).toEqual([]);
    render(<ReviewRequiredPanel report={plain} />);
    expect(
      screen.queryByText(/some lists show only the most relevant entries/),
    ).not.toBeInTheDocument();

    const limited = reportWithBacnet();
    limited.arch_insights = {
      ...limited.arch_insights,
      analysis_provenance: {
        report_limits: {
          connections: { total: 186742, listed: 20000 },
          devices: { total: 90001, listed: 5000 },
          outbound_paths: { total: 10, listed: 10 },
          connection_paths: { total: 30000, listed: 20000 },
        },
      },
    };
    expect(reportLimitSummary(limited)).toEqual([
      "20,000 of 186,742 connections",
      "5,000 of 90,001 hosts",
      "20,000 of 30,000 distinct connections (host pair and service)",
    ]);
    const { container } = render(<ReviewRequiredPanel report={limited} />);
    expect(container.textContent).toContain(
      "20,000 of 186,742 connections · 5,000 of 90,001 hosts",
    );
    expect(container.textContent).toContain(
      "Totals, counts and detector results cover the whole capture",
    );
  });
});

describe("Detection Context mismatch notice", () => {
  const withHosts = (hosts: number, inventoryOnly?: number) => {
    const report = createMockReport();
    report.modules.device_panel = {
      ...report.modules.device_panel,
      hosts,
      ...(inventoryOnly === undefined
        ? {}
        : {
            inventory_only_hosts: inventoryOnly,
            observed_hosts: hosts - inventoryOnly,
          }),
    };
    return report;
  };

  it("warns when at least half of the devices are only in the asset list", () => {
    const notice = contextMismatchNotice(withHosts(10135, 10123));
    expect(notice).toContain(
      "10,123 of 10,135 devices appear only in the Detection Context asset list",
    );
    expect(notice).toContain("different capture");
    expect(contextMismatchNotice(withHosts(100, 50))).not.toBeNull(); // exactly half counts
  });

  it("stays quiet for a small gap, a full match, or a report without the split", () => {
    expect(contextMismatchNotice(withHosts(100, 49))).toBeNull();
    expect(contextMismatchNotice(withHosts(100, 0))).toBeNull();
    expect(contextMismatchNotice(withHosts(100))).toBeNull();
    expect(contextMismatchNotice(withHosts(0, 0))).toBeNull();
  });

  it("is shown in the Review required panel", () => {
    render(<ReviewRequiredPanel report={withHosts(10135, 10123)} />);
    expect(
      screen.getByText("Detection Context may not match this capture"),
    ).toBeInTheDocument();
    cleanup();
    render(<ReviewRequiredPanel report={withHosts(12, 0)} />);
    expect(
      screen.queryByText("Detection Context may not match this capture"),
    ).not.toBeInTheDocument();
  });
});

describe("connection direction notice", () => {
  const withCorrected = (count?: number) => {
    const report = createMockReport();
    report.arch_insights = {
      analysis_provenance:
        count === undefined ? {} : { orientation_corrected_connections: count },
    };
    return report;
  };

  it("says how many connections were turned around", () => {
    expect(orientationNotice(withCorrected(2577))).toContain(
      "2,577 TCP connections were picked up mid-connection",
    );
    expect(orientationNotice(withCorrected(1))).toContain(
      "1 TCP connection was picked up",
    );
  });

  it("stays quiet when none were, or the report does not say", () => {
    expect(orientationNotice(withCorrected(0))).toBeNull();
    expect(orientationNotice(withCorrected())).toBeNull();
    expect(orientationNotice(createMockReport())).toBeNull();
  });

  it("is shown in the Review required panel", () => {
    render(<ReviewRequiredPanel report={withCorrected(2577)} />);
    expect(
      screen.getByText("Some connection directions were corrected"),
    ).toBeInTheDocument();
  });
});

describe("capture timing notice", () => {
  const withTiming = (flag?: boolean) => {
    const report = createMockReport();
    report.arch_insights = {
      analysis_provenance:
        flag === undefined ? {} : { capture_has_no_timing: flag },
    };
    return report;
  };

  it("warns when every packet has the same timestamp", () => {
    expect(timingNotice(withTiming(true))).toContain("same timestamp");
    expect(timingNotice(withTiming(true))).toContain("not meaningful");
  });

  it("stays quiet otherwise", () => {
    expect(timingNotice(withTiming(false))).toBeNull();
    expect(timingNotice(withTiming())).toBeNull();
    expect(timingNotice(createMockReport())).toBeNull();
  });

  it("is shown in the Review required panel", () => {
    render(<ReviewRequiredPanel report={withTiming(true)} />);
    expect(screen.getByText("Capture timing is missing")).toBeInTheDocument();
  });
});

describe("OT protocols identified only by port", () => {
  const conn = (src: string, dst: string, port: number, proto = "tcp") => ({
    "src_endpoint.ip": src,
    "dst_endpoint.ip": dst,
    "dst_endpoint.port": port,
    "service.name": `${proto}/${port}`,
    "connection_info.protocol_name": proto,
    state: "SF",
    success: true,
  });

  function unnamedReport(unknown: Record<string, number>) {
    const report = createMockReport();
    report.modules.service_count_panel.service_connections_count = {
      known_services: [{ name: "dns", port: 53, count: 5 }],
      unknown_services: unknown,
    };
    report.modules.connection_success_panel.connections = [
      conn("10.200.1.18", "10.50.1.54", 44818),
      conn("10.200.1.19", "10.50.1.54", 44818),
      conn("10.10.10.30", "10.10.10.10", 102),
      conn("10.1.1.1", "10.1.1.2", 51054),
    ] as never;
    return report;
  }

  it("names well-known industrial ports among the unnamed services, busiest first", () => {
    const hints = portBasedOtHints(
      unnamedReport({
        "tcp/102": 9778,
        "tcp/44818": 1,
        "tcp/51054": 2,
        "udp/47808": 3,
        unknown: 1,
      }),
    );
    expect(hints.map((h) => [h.service, h.label])).toEqual([
      ["tcp/102", "S7comm / ISO-TSAP (also MMS, ICCP)"],
      ["udp/47808", "BACnet/IP"],
      ["tcp/44818", "EtherNet/IP"],
    ]);
    expect(hints[0].connections).toBe(9778);
  });

  it("counts the hosts that talked on that port, and ignores other ports", () => {
    const hints = portBasedOtHints(
      unnamedReport({ "tcp/44818": 2, "tcp/51054": 1 }),
    );
    expect(hints).toHaveLength(1);
    expect(hints[0].hosts).toBe(3); // 10.200.1.18, 10.200.1.19 and the server
  });

  it("finds nothing when no unnamed service is on an industrial port", () => {
    expect(
      portBasedOtHints(unnamedReport({ "tcp/51054": 2, "tcp/3479": 1 })),
    ).toEqual([]);
    expect(portBasedOtHints(createMockReport())).toEqual([]);
  });

  it("replaces 'None identified' with the port hints, marked as port-only", () => {
    render(<ReviewRequiredPanel report={unnamedReport({ "tcp/44818": 2 })} />);
    expect(
      screen.queryByText(/None identified \(check the capture point/),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(
        /None identified by Zeek, but these well-known OT ports carry traffic/,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/EtherNet\/IP \(by port only\)/),
    ).toBeInTheDocument();
  });

  it("keeps the original message when there is nothing to hint at", () => {
    cleanup();
    render(<ReviewRequiredPanel report={unnamedReport({ "tcp/51054": 2 })} />);
    expect(
      screen.getByText(/None identified \(check the capture point/),
    ).toBeInTheDocument();
    expect(screen.queryByText(/by port only/)).not.toBeInTheDocument();
  });

  it("lists port hints after the protocols Zeek did identify", () => {
    cleanup();
    const report = unnamedReport({ "tcp/44818": 2 });
    report.modules.service_count_panel.service_connections_count.known_services =
      [{ name: "modbus", port: 502, count: 4 }];
    render(<ReviewRequiredPanel report={report} />);
    expect(screen.getByText(/Also on well-known OT ports/)).toBeInTheDocument();
    expect(screen.getByText(/modbus/)).toBeInTheDocument();
  });
});

describe("findings that did not fit in the report", () => {
  const withLimit = (findings: Record<string, unknown> | undefined) => {
    const report = createMockReport();
    report.arch_insights = {
      ...report.arch_insights,
      analysis_provenance: { report_limits: findings ? { findings } : {} },
    } as never;
    return report;
  };

  it("says what was left out, by severity and by detector, most numerous first", () => {
    const notice = unlistedFindingsNotice(
      withLimit({
        total: 351422,
        listed: 57,
        omitted_by_severity: { low: 340000, medium: 11365, unrated: 0 },
        omitted_by_module: [
          { module_id: "unknown_rogue_devices", count: 300000 },
          { module_id: "deprecated_insecure_services_protocols", count: 40000 },
          { module_id: "weird_protocol_violations", count: 5000 },
          { module_id: "fourth_one", count: 10 },
        ],
        omitted_module_count: 11,
      }),
    );
    expect(notice).toBe(
      "351,365 detector findings are not listed: 11,365 medium, 340,000 low. " +
        "Most are from unknown rogue devices (300,000), deprecated insecure services protocols (40,000), weird protocol violations (5,000), among 11 detectors. " +
        "The most severe findings are listed first.",
    );
  });

  it("copes with older reports that say only how many were listed, and with none left out", () => {
    expect(unlistedFindingsNotice(withLimit({ total: 500, listed: 57 }))).toBe(
      "443 detector findings are not listed. The most severe findings are listed first.",
    );
    expect(
      unlistedFindingsNotice(withLimit({ total: 1, listed: 0 })),
    ).toContain("1 detector finding is not listed");
    expect(
      unlistedFindingsNotice(withLimit({ total: 60, listed: 60 })),
    ).toBeNull();
    expect(unlistedFindingsNotice(withLimit(undefined))).toBeNull();
    expect(unlistedFindingsNotice(createMockReport())).toBeNull();
  });

  it("shows it in the Review required panel next to the other limited lists", () => {
    render(
      <ReviewRequiredPanel
        report={withLimit({
          total: 1000,
          listed: 57,
          omitted_by_severity: { low: 943 },
          omitted_by_module: [{ module_id: "port_host_scanning", count: 943 }],
          omitted_module_count: 1,
        })}
      />,
    );
    expect(screen.getByText(/57 of 1,000 findings/)).toBeInTheDocument();
    expect(
      screen.getByText(/943 detector findings are not listed: 943 low/),
    ).toBeInTheDocument();
    expect(screen.getByText(/port host scanning \(943\)/)).toBeInTheDocument();
  });
});
