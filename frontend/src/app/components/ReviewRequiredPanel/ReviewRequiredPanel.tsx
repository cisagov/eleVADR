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

  return (
    <section
      id="review-required"
      className="review-required"
      aria-label="Review required"
    >
      <h3>Review required: this report is a starting point, not a verdict</h3>
      <p className="review-required-lead">
        These results come from one passive capture and a set of detectors. They
        are indicators to check against what you expect on your network. They
        are not a security score. A report with no findings does not mean the
        network is secure, and a finding does not by itself mean something is
        wrong. Treat anything you did not expect as something to look into.
      </p>

      <h4>OT/ICS protocols seen in this capture: was each one expected?</h4>
      {protocols.length > 0 ? (
        <table className="review-required-table">
          <thead>
            <tr>
              <th>Protocol</th>
              <th>Connections</th>
              <th>Hosts involved</th>
              <th>Ports</th>
            </tr>
          </thead>
          <tbody>
            {protocols.map((item) => (
              <tr key={item.name}>
                <td>
                  <PivotValue
                    filter={{ key: "service", value: item.name, label: "Service" }}
                    filters={filters}
                    onFilter={onFilter ?? (() => undefined)}
                  >
                    {item.name}
                  </PivotValue>
                </td>
                <td>{item.connections.toLocaleString()}</td>
                <td>{item.hosts ? item.hosts.toLocaleString() : "—"}</td>
                <td>{item.ports.length ? item.ports.join(", ") : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p>
          No OT/ICS protocols were identified in this capture. If you expected
          some, check the capture point and the Zeek packages in use.
        </p>
      )}
      <p className="review-required-note">
        If a protocol here is one you do not use or did not expect, find out
        which devices are producing it before relying on any other result.
      </p>

      <h4>Other things to check against your expectations</h4>
      <ul>
        <li>
          {findingCount.toLocaleString()} detector finding
          {findingCount === 1 ? "" : "s"}: open each one and decide whether the
          behavior was expected. Some findings are leads that need
          corroboration from other records.
        </li>
        {coverage && (
          <li>
            {coverage.insufficient.length.toLocaleString()} selected module
            {coverage.insufficient.length === 1 ? "" : "s"} saw no relevant
            traffic (see Detector Coverage). That is expected for protocols you
            do not use. If it names one you do use, the capture may be missing
            it.
          </li>
        )}
        <li>
          Only modules you selected were run. Enable any module you are even
          remotely concerned about; a module for something you do not run will
          simply report no relevant traffic.
        </li>
      </ul>
    </section>
  );
};

export default ReviewRequiredPanel;
