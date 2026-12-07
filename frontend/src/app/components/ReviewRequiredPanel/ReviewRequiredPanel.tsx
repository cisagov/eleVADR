import React, { useMemo } from "react";
import { ElevadrReport } from "../../types/Report";
import { InvestigationFilter } from "../../types/Investigation";
import PivotValue from "../PivotValue/PivotValue";
import { coverageView } from "../DetectorCoveragePanel/DetectorCoveragePanel";
import { deriveFindings } from "../FindingsPanel/FindingsPanel";
import "./ReviewRequiredPanel.css";

/** OT/ICS protocol service names the report classifies as operational-technology traffic. */
export const OT_PROTOCOLS = [
  "modbus",
  "dnp3",
  "s7comm",
  "enip",
  "bacnet",
  "mms",
  "iec61850",
] as const;

export interface ObservedProtocol {
  name: string;
  connections: number;
  hosts: number;
  ports: number[];
}

/** Summarizes every OT/ICS protocol seen in the capture, for the user to judge against what they expect. */
export function observedOtProtocols(report: ElevadrReport): ObservedProtocol[] {
  const known =
    report.modules?.service_count_panel?.service_connections_count
      ?.known_services ?? [];
  const connections = report.modules?.connection_success_panel?.connections ?? [];
  const byName = new Map<string, ObservedProtocol>();
  const hostSets = new Map<string, Set<string>>();
  const isOt = (name: string) =>
    (OT_PROTOCOLS as readonly string[]).includes(name.toLowerCase());

  for (const item of known) {
    const name = String(item.name || "").toLowerCase();
    if (!isOt(name)) continue;
    const row = byName.get(name) ?? { name, connections: 0, hosts: 0, ports: [] };
    row.connections += Number(item.count) || 0;
    if (item.port && !row.ports.includes(item.port)) row.ports.push(item.port);
    byName.set(name, row);
  }
  for (const line of connections) {
    const name = String(line["service.name"] || "").toLowerCase();
    if (!isOt(name)) continue;
    const set = hostSets.get(name) ?? new Set<string>();
    if (line["src_endpoint.ip"]) set.add(String(line["src_endpoint.ip"]));
    if (line["dst_endpoint.ip"]) set.add(String(line["dst_endpoint.ip"]));
    hostSets.set(name, set);
    if (!byName.has(name))
      byName.set(name, { name, connections: 0, hosts: 0, ports: [] });
  }
  for (const [name, set] of hostSets) {
    const row = byName.get(name)!;
    row.hosts = set.size;
    if (!row.connections)
      row.connections = connections.filter(
        (l) => String(l["service.name"] || "").toLowerCase() === name,
      ).length;
  }
  return [...byName.values()].sort((a, b) => b.connections - a.connections);
}

const LIMIT_LABELS: Record<string, string> = {
  findings: "findings (most severe first)",
  connections: "connections",
  devices: "hosts",
  outbound_paths: "outbound paths",
  cross_segment_paths: "cross-segment paths",
};

/** Lists the report limited because the capture was very large, e.g. "5,000 of 90,001 hosts". Empty when none were. */
export function reportLimitSummary(report: ElevadrReport): string[] {
  const provenance = report.arch_insights?.analysis_provenance as Record<string, unknown> | undefined;
  const limits = provenance?.report_limits as Record<string, { total?: number; listed?: number }> | undefined;
  if (!limits || typeof limits !== "object") return [];
  return Object.entries(limits)
    .filter(([, value]) => Number(value?.total) > Number(value?.listed))
    .map(
      ([key, value]) =>
        `${Number(value.listed).toLocaleString()} of ${Number(value.total).toLocaleString()} ${LIMIT_LABELS[key] ?? key.replace(/_/g, " ")}`,
    );
}

interface Props {
  report: ElevadrReport;
  filters?: InvestigationFilter[];
  onFilter?: (filter: InvestigationFilter) => void;
}

const ReviewRequiredPanel: React.FC<Props> = ({
  report,
  filters = [],
  onFilter,
}) => {
  const protocols = useMemo(() => observedOtProtocols(report), [report]);
  const findingCount = useMemo(
    () => deriveFindings(report).filter((f) => f.id.startsWith("detector:")).length,
    [report],
  );
  const coverage = coverageView(report);

  const noTraffic = coverage?.insufficient.length;
  const limited = reportLimitSummary(report);

  return (
    <section
      id="review-required"
      className="review-required"
      aria-label="Review required"
    >
      <p className="review-required-lead">
        <strong>Review required:</strong> a starting point, not a verdict.
        Check these results against what you expect on your network.
      </p>
      <div className="review-required-cells">
        <div>
          <span>OT/ICS protocols seen: was each expected?</span>
          {protocols.length > 0 ? (
            protocols.map((item) => (
              <strong key={item.name} className="review-required-protocol">
                <PivotValue
                  filter={{ key: "service", value: item.name, label: "Service" }}
                  filters={filters}
                  onFilter={onFilter ?? (() => undefined)}
                >
                  {item.name}
                </PivotValue>
                {` · ${item.connections.toLocaleString()} connection${item.connections === 1 ? "" : "s"}`}
                {item.hosts ? ` · ${item.hosts.toLocaleString()} hosts` : ""}
                {item.ports.length ? ` · port ${item.ports.join(", ")}` : ""}
              </strong>
            ))
          ) : (
            <strong>None identified (check the capture point if you expected some)</strong>
          )}
        </div>
        <div>
          <span>Detector findings</span>
          <strong>
            {findingCount.toLocaleString()} to review, each may need corroboration
          </strong>
        </div>
        {limited.length > 0 && (
          <div className="review-required-limits">
            <span>This capture is very large, so some lists show only the most relevant entries</span>
            <strong>
              {limited.join(" · ")}. Totals, counts and detector results cover the whole capture.
            </strong>
          </div>
        )}
        {coverage && (
          <div>
            <span>Selected modules with no relevant traffic</span>
            <strong>
              {(noTraffic ?? 0).toLocaleString()}, expected for protocols you do not use (see Detector Coverage)
            </strong>
          </div>
        )}
      </div>
    </section>
  );
};

export default ReviewRequiredPanel;
