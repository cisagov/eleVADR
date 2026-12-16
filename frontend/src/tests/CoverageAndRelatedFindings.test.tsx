import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import "@testing-library/jest-dom";
import DetectorCoveragePanel, {
  coverageView,
} from "../app/components/DetectorCoveragePanel/DetectorCoveragePanel";
import FindingsPanel, {
  deriveFindings,
  groupRelatedFindings,
} from "../app/components/FindingsPanel/FindingsPanel";
import {
  MODULE_VALUE_RATINGS,
  moduleValue,
} from "../app/components/DetectionConfiguration/moduleValueRatings";
import { ALL_DETECTION_MODULES } from "../app/components/DetectionConfiguration/moduleCatalog";
import { createMockReport } from "./reportFactory";

function withCoverage() {
  const report = createMockReport();
  report.arch_insights = {
    ...report.arch_insights,
    coverage_summary: {
      modules_completed: 3,
      modules_not_selected: 2,
      modules_failed: 0,
      sufficient_inputs_over_completed: "2/3",
      fired_over_completed: "1/3",
      with_findings: ["dns_source_drift"],
      evaluated_without_findings: ["ot_external_dns_resolver"],
      insufficient_inputs: ["ot_management_certificate_risk"],
      modules_without_declared_inputs: [],
      modules_disabled_by_default_and_not_selected: [
        "kerberos_asrep_roastable_accounts",
      ],
      zeek_log_rows: { conn: 16, dns: 4 },
      not_assessed: ["no_applicable_traffic: example"],
    },
    detector_results: [
      {
        module_id: "ot_management_certificate_risk",
        coverage: {
          status: "insufficient_inputs",
          inputs_missing: ["ssl", "x509"],
          inputs_required_any_of: [],
          required_any_of_missing: false,
          inputs_declared: true,
          module_warnings: [],
        },
      },
    ],
  };
  return report;
}

describe("detector coverage panel", () => {
  it("is absent for reports without coverage_summary (older reports)", () => {
    const report = createMockReport();
    expect(coverageView(report)).toBeUndefined();
    const { container } = render(<DetectorCoveragePanel report={report} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("shows inputs-available and fired counts as separate numbers and lists missing logs", () => {
    render(<DetectorCoveragePanel report={withCoverage()} />);
    expect(screen.getByText("2/3")).toBeInTheDocument();
    expect(screen.getByText("1/3")).toBeInTheDocument();
    expect(
      screen.getByText(/modules saw no relevant traffic/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/no ssl \+ x509 traffic in this capture/),
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /expected if your network does not use these protocols/i,
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Disabled by default and not run/),
    ).toBeInTheDocument();
  });
});

describe("related findings", () => {
  function reportWithGroup() {
    const report = createMockReport();
    const base = {
      severity: "high",
      summary: "s",
      confidence: "high",
      detection_basis: "protocol_log",
      devices: ["10.0.0.5"],
      services: [],
      tags: [],
    };
    report.arch_insights = {
      ...report.arch_insights,
      detector_findings: [
        {
          ...base,
          title: "A",
          module_id: "ntp_source_drift",
          metadata: {
            event_group_key: "ntp-1",
            event_group_size: 2,
            event_group_modules: [
              "ntp_internet_multi_dest_ot",
              "ntp_source_drift",
            ],
          },
        },
        {
          ...base,
          title: "B",
          module_id: "ntp_internet_multi_dest_ot",
          metadata: {
            event_group_key: "ntp-1",
            event_group_size: 2,
            event_group_modules: [
              "ntp_internet_multi_dest_ot",
              "ntp_source_drift",
            ],
            also_reported_by: [{ module_id: "x", title: "T" }],
          },
        },
        { ...base, title: "C", module_id: "dns_source_drift", metadata: {} },
      ],
    };
    return report;
  }

  it("derives group fields from finding metadata", () => {
    const findings = deriveFindings(reportWithGroup()).filter(
      (f) => f.moduleId,
    );
    const a = findings.find((f) => f.title === "A")!;
    expect(a.eventGroupKey).toBe("ntp-1");
    expect(a.eventGroupSize).toBe(2);
    expect(findings.find((f) => f.title === "B")!.alsoReportedBy).toEqual([
      { moduleId: "x", title: "T" },
    ]);
    expect(
      findings.find((f) => f.title === "C")!.eventGroupKey,
    ).toBeUndefined();
  });

  it("collapses a group to its first finding and counts what was hidden", () => {
    const detector = deriveFindings(reportWithGroup()).filter((f) =>
      f.id.startsWith("detector:"),
    );
    const { rows, hidden } = groupRelatedFindings(detector);
    expect(rows).toHaveLength(2);
    expect(hidden.get("ntp-1")).toBe(1);
  });

  it("offers a grouping toggle only when related findings exist and applies it", () => {
    const report = reportWithGroup();
    render(
      <FindingsPanel
        report={report}
        filters={[]}
        onFilter={() => {}}
        onSelect={() => {}}
      />,
    );
    const toggle = screen.getByLabelText(/Group related findings/);
    const rowsBefore = screen.getAllByRole("button", {
      name: "Why flagged?",
    }).length;
    fireEvent.click(toggle);
    const rowsAfter = screen.getAllByRole("button", {
      name: "Why flagged?",
    }).length;
    expect(rowsAfter).toBe(rowsBefore - 1);
  });

  it("does not show the toggle when no finding is related", () => {
    render(
      <FindingsPanel
        report={createMockReport()}
        filters={[]}
        onFilter={() => {}}
        onSelect={() => {}}
      />,
    );
    expect(
      screen.queryByLabelText(/Group related findings/),
    ).not.toBeInTheDocument();
  });
});

describe("module value ratings", () => {
  it("covers every module in the catalog with a known rating", () => {
    const ids = [...ALL_DETECTION_MODULES] as string[];
    expect(ids.length).toBe(75);
    for (const id of ids) {
      expect(moduleValue(id), id).toBeDefined();
    }
    const counts: Record<string, number> = {};
    for (const v of Object.values(MODULE_VALUE_RATINGS))
      counts[v.rating] = (counts[v.rating] || 0) + 1;
    expect(counts).toEqual({
      High: 20,
      Conditional: 38,
      Triage: 15,
      "Unavailable on stock": 2,
    });
  });
});
