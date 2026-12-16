import React from "react";
import { ElevadrReport } from "../../types/Report";
import { formatModuleTitle } from "../DetectionConfiguration/analysisPresentation";
import Panel from "../Panel/Panel";
import "./DetectorCoveragePanel.css";

type UnknownRecord = Record<string, unknown>;

interface ModuleCoverage {
  moduleId: string;
  status: string;
  missing: string[];
  requiredAnyOf: string[];
  anyOfMissing: boolean;
  inputsDeclared: boolean;
  warnings: string[];
}

export interface CoverageView {
  sufficient: string;
  fired: string;
  completed: number;
  withFindings: string[];
  noFindings: string[];
  insufficient: ModuleCoverage[];
  undeclared: string[];
  disabledByDefault: string[];
  notSelected: number;
  failed: number;
  logRows: Record<string, number>;
  notAssessed: string[];
}

function record(value: unknown): UnknownRecord | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as UnknownRecord)
    : undefined;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.map(String).filter(Boolean) : [];
}

/** Returns undefined for reports that predate coverage reporting (older PCAP reports, imported JSON). */
export function coverageView(report: ElevadrReport): CoverageView | undefined {
  const summary = record(report.arch_insights?.coverage_summary);
  if (!summary) return undefined;
  const results = report.arch_insights?.detector_results;
  const insufficient: ModuleCoverage[] = [];
  if (Array.isArray(results)) {
    for (const raw of results) {
      const row = record(raw);
      const coverage = record(row?.coverage);
      if (!row || !coverage || coverage.status !== "insufficient_inputs")
        continue;
      insufficient.push({
        moduleId: String(row.module_id),
        status: String(coverage.status),
        missing: strings(coverage.inputs_missing),
        requiredAnyOf: strings(coverage.inputs_required_any_of),
        anyOfMissing: coverage.required_any_of_missing === true,
        inputsDeclared: coverage.inputs_declared !== false,
        warnings: strings(coverage.module_warnings),
      });
    }
  }
  const logRows: Record<string, number> = {};
  for (const [name, value] of Object.entries(
    record(summary.zeek_log_rows) ?? {},
  ))
    logRows[name] = Number(value) || 0;
  return {
    sufficient: String(summary.sufficient_inputs_over_completed ?? "—"),
    fired: String(summary.fired_over_completed ?? "—"),
    completed: Number(summary.modules_completed) || 0,
    withFindings: strings(summary.with_findings),
    noFindings: strings(summary.evaluated_without_findings),
    insufficient: insufficient.sort((a, b) =>
      a.moduleId.localeCompare(b.moduleId),
    ),
    undeclared: strings(summary.modules_without_declared_inputs),
    disabledByDefault: strings(
      summary.modules_disabled_by_default_and_not_selected,
    ),
    notSelected: Number(summary.modules_not_selected) || 0,
    failed: Number(summary.modules_failed) || 0,
    logRows,
    notAssessed: strings(summary.not_assessed),
  };
}

function missingText(item: ModuleCoverage): string {
  if (item.missing.length)
    return `no ${item.missing.join(" + ")} traffic in this capture`;
  if (item.anyOfMissing)
    return `none of ${item.requiredAnyOf.join(", ")} seen in this capture`;
  return "no relevant traffic in this capture";
}

const DetectorCoveragePanel: React.FC<{ report: ElevadrReport }> = ({
  report,
}) => {
  const view = coverageView(report);
  if (!view) return null;
  const logs = Object.entries(view.logRows).sort((a, b) => b[1] - a[1]);
  return (
    <Panel id="detector-coverage" title="Detector Coverage">
      <section
        className="coverage-panel"
        aria-label="Detector coverage for this analysis"
      >
        <p className="coverage-lead">
          A module with no findings either looked at relevant traffic and saw
          nothing, or saw no relevant traffic at all, for example because your
          network does not use that protocol. The second case is expected when
          you selected a module for something you do not run. Check the lists
          below against what you expect to see on your network.
        </p>
        <div className="coverage-metrics">
          <div className="coverage-metric">
            <strong>{view.sufficient}</strong>
            <span>modules saw relevant traffic to examine</span>
          </div>
          <div className="coverage-metric">
            <strong>{view.fired}</strong>
            <span>modules produced findings</span>
          </div>
          <div className="coverage-metric">
            <strong>{view.insufficient.length}</strong>
            <span>modules saw no relevant traffic</span>
          </div>
        </div>

        {view.insufficient.length > 0 && (
          <details className="coverage-details">
            <summary>
              Selected modules that saw no relevant traffic (
              {view.insufficient.length}) — expected if your network does not
              use these protocols
            </summary>
            <ul>
              {view.insufficient.map((item) => (
                <li key={item.moduleId}>
                  <strong>{formatModuleTitle(item.moduleId)}</strong>
                  <span> — {missingText(item)}</span>
                </li>
              ))}
            </ul>
          </details>
        )}
        {view.noFindings.length > 0 && (
          <details className="coverage-details">
            <summary>
              Saw relevant traffic and found nothing ({view.noFindings.length})
            </summary>
            <ul>
              {view.noFindings.map((id) => (
                <li key={id}>
                  {formatModuleTitle(id)}
                  {view.undeclared.includes(id) && (
                    <em>
                      {" "}
                      — declares no required logs, so this is a weaker result
                    </em>
                  )}
                </li>
              ))}
            </ul>
          </details>
        )}
        {logs.length > 0 && (
          <p className="coverage-logs">
            <strong>Zeek log rows seen:</strong>{" "}
            {logs
              .map(([name, rows]) => `${name} ${rows.toLocaleString()}`)
              .join(" · ")}
          </p>
        )}
        {view.disabledByDefault.length > 0 && (
          <p className="coverage-note">
            Disabled by default and not run (stock Zeek cannot supply their
            evidence):{" "}
            {view.disabledByDefault.map(formatModuleTitle).join(", ")}.
          </p>
        )}
        {view.notAssessed.length > 0 && (
          <details className="coverage-details">
            <summary>What “saw relevant traffic” does not prove</summary>
            <ul>
              {view.notAssessed.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </details>
        )}
      </section>
    </Panel>
  );
};

export default DetectorCoveragePanel;
