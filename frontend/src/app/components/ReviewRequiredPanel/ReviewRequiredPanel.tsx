import React, { useMemo } from "react";
import { ElevadrReport } from "../../types/Report";
import { InvestigationFilter } from "../../types/Investigation";
import PivotValue from "../PivotValue/PivotValue";
import { coverageView } from "../DetectorCoveragePanel/DetectorCoveragePanel";
import { deriveFindings } from "../FindingsPanel/FindingsPanel";
import { unnamedServicePort } from "../../utils/serviceGroups";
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
  const connections =
    report.modules?.connection_success_panel?.connections ?? [];
  const byName = new Map<string, ObservedProtocol>();
  const hostSets = new Map<string, Set<string>>();
  const isOt = (name: string) =>
    (OT_PROTOCOLS as readonly string[]).includes(name.toLowerCase());

  for (const item of known) {
    const name = String(item.name || "").toLowerCase();
    if (!isOt(name)) continue;
    const row = byName.get(name) ?? {
      name,
      connections: 0,
      hosts: 0,
      ports: [],
    };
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

/** Well-known industrial ports, for traffic Zeek could not identify (its analyzers cover only some OT protocols). */
const OT_PORT_LABELS: Record<number, string> = {
  102: "S7comm / ISO-TSAP (also MMS, ICCP)",
  502: "Modbus/TCP",
  789: "Red Lion Crimson",
  1089: "Foundation Fieldbus HSE",
  1090: "Foundation Fieldbus HSE",
  1091: "Foundation Fieldbus HSE",
  1911: "Niagara Fox",
  1962: "PCWorx",
  2222: "EtherNet/IP (implicit I/O)",
  2404: "IEC 60870-5-104",
  2455: "CODESYS",
  4840: "OPC UA",
  4843: "OPC UA (TLS)",
  5094: "HART-IP",
  9600: "OMRON FINS",
  18245: "GE SRTP",
  18246: "GE SRTP",
  20000: "DNP3",
  20547: "ProConOS",
  34962: "PROFINET",
  34963: "PROFINET",
  34964: "PROFINET",
  44818: "EtherNet/IP",
  47808: "BACnet/IP",
};

export interface PortHint {
  /** The unnamed service, for example "tcp/44818". */
  service: string;
  label: string;
  port: number;
  connections: number;
  hosts: number;
}

/**
 * Unnamed services on well-known industrial ports, for example "tcp/44818" (EtherNet/IP). Zeek labels only the
 * protocols it has analyzers for, so the main OT traffic of a capture can show up as an unnamed service; a port
 * match is a hint, not a confirmation.
 */
export function portBasedOtHints(report: ElevadrReport): PortHint[] {
  const unknown =
    report.modules?.service_count_panel?.service_connections_count
      ?.unknown_services ?? {};
  const connections =
    report.modules?.connection_success_panel?.connections ?? [];
  const hints: PortHint[] = [];
  for (const [service, count] of Object.entries(unknown)) {
    const port = unnamedServicePort(service);
    const label = port === null ? undefined : OT_PORT_LABELS[port];
    if (port === null || !label) continue;
    const hosts = new Set<string>();
    for (const line of connections) {
      if (
        line["dst_endpoint.port"] !== port ||
        `${line["connection_info.protocol_name"]}/${port}` !== service
      )
        continue;
      if (line["src_endpoint.ip"]) hosts.add(String(line["src_endpoint.ip"]));
      if (line["dst_endpoint.ip"]) hosts.add(String(line["dst_endpoint.ip"]));
    }
    hints.push({
      service,
      label,
      port,
      connections: Number(count) || 0,
      hosts: hosts.size,
    });
  }
  return hints.sort((a, b) => b.connections - a.connections);
}

const LIMIT_LABELS: Record<string, string> = {
  findings: "findings (most severe first)",
  connections: "connections",
  connection_paths: "distinct connections (host pair and service)",
  devices: "hosts",
  outbound_paths: "outbound paths",
  cross_segment_paths: "cross-segment paths",
  device_services: "service names listed on devices",
};

/** Lists the report limited because the capture was very large, e.g. "5,000 of 90,001 hosts". Empty when none were. */
export function reportLimitSummary(report: ElevadrReport): string[] {
  const provenance = report.arch_insights?.analysis_provenance as
    | Record<string, unknown>
    | undefined;
  const limits = provenance?.report_limits as
    | Record<string, { total?: number; listed?: number }>
    | undefined;
  if (!limits || typeof limits !== "object") return [];
  return Object.entries(limits)
    .filter(([, value]) => Number(value?.total) > Number(value?.listed))
    .map(
      ([key, value]) =>
        `${Number(value.listed).toLocaleString()} of ${Number(value.total).toLocaleString()} ${LIMIT_LABELS[key] ?? key.replace(/_/g, " ")}`,
    );
}

const SEVERITY_ORDER = [
  "critical",
  "high",
  "medium",
  "low",
  "informational",
  "unrated",
];

const moduleLabel = (id: string): string => id.replace(/_/g, " ");

/**
 * What the detector findings that did not fit in the report were, e.g. "340,000 low and 11,365 medium. Mostly from
 * unknown rogue devices (300,000) and ...". Null when nothing was left out, or for reports that do not say.
 */
export function unlistedFindingsNotice(report: ElevadrReport): string | null {
  const provenance = report.arch_insights?.analysis_provenance as
    | { report_limits?: { findings?: Record<string, unknown> } }
    | undefined;
  const limit = provenance?.report_limits?.findings as
    | {
        total?: number;
        listed?: number;
        omitted_by_severity?: Record<string, number>;
        omitted_by_module?: Array<{ module_id?: string; count?: number }>;
        omitted_module_count?: number;
      }
    | undefined;
  const omitted = Number(limit?.total) - Number(limit?.listed);
  if (!limit || !Number.isFinite(omitted) || omitted <= 0) return null;
  const bySeverity = Object.entries(limit.omitted_by_severity ?? {})
    .filter(([, count]) => Number(count) > 0)
    .sort(
      ([a], [b]) =>
        (SEVERITY_ORDER.indexOf(a) + 1 || 99) -
        (SEVERITY_ORDER.indexOf(b) + 1 || 99),
    )
    .map(([name, count]) => `${Number(count).toLocaleString()} ${name}`);
  const modules = (limit.omitted_by_module ?? [])
    .filter((entry) => entry.module_id && Number(entry.count) > 0)
    .slice(0, 3)
    .map(
      (entry) =>
        `${moduleLabel(String(entry.module_id))} (${Number(entry.count).toLocaleString()})`,
    );
  const parts = [
    `${omitted.toLocaleString()} detector finding${omitted === 1 ? " is" : "s are"} not listed`,
  ];
  if (bySeverity.length) parts[0] += `: ${bySeverity.join(", ")}`;
  let text = `${parts[0]}.`;
  if (modules.length) {
    const more =
      Number(limit.omitted_module_count) > modules.length
        ? `, among ${Number(limit.omitted_module_count)} detectors`
        : "";
    text += ` Most are from ${modules.join(", ")}${more}.`;
  }
  return `${text} The most severe findings are listed first.`;
}

/**
 * A warning when at least half of the listed devices exist only in the Detection Context asset list. That usually
 * means the context was built from a different capture, which skews device counts and any detector that compares
 * traffic with the asset list. Null when the report has no such split or the mismatch is small.
 */
export function contextMismatchNotice(report: ElevadrReport): string | null {
  const panel = report.modules?.device_panel;
  const hosts = Number(panel?.hosts);
  const inventoryOnly = Number(panel?.inventory_only_hosts);
  if (
    panel?.inventory_only_hosts === undefined ||
    !Number.isFinite(hosts) ||
    !Number.isFinite(inventoryOnly) ||
    hosts <= 0 ||
    inventoryOnly * 2 < hosts
  ) {
    return null;
  }
  return `${inventoryOnly.toLocaleString()} of ${hosts.toLocaleString()} devices appear only in the Detection Context asset list, not in this capture. The context may have been built from a different capture, which can change device counts and findings such as unknown devices and new conversations. Create a context from this capture to compare.`;
}

/**
 * How many TCP connections were turned around because the capture began mid-connection (Zeek recorded the server
 * as the originator). Null when none were, or for reports that do not say.
 */
export function orientationNotice(report: ElevadrReport): string | null {
  const provenance = report.arch_insights?.analysis_provenance as
    | { orientation_corrected_connections?: number }
    | undefined;
  const count = Number(provenance?.orientation_corrected_connections);
  if (!Number.isFinite(count) || count <= 0) return null;
  return `${count.toLocaleString()} TCP connection${count === 1 ? " was" : "s were"} picked up mid-connection and recorded backwards (the server as the originator). They were turned around so servers are not mistaken for clients and client ports are not counted as services.`;
}

/** A warning for captures where every packet has the same timestamp, so nothing about timing can be trusted. */
export function timingNotice(report: ElevadrReport): string | null {
  const provenance = report.arch_insights?.analysis_provenance as
    | { capture_has_no_timing?: boolean }
    | undefined;
  if (provenance?.capture_has_no_timing !== true) return null;
  return 'Every packet in this capture has the same timestamp, so it looks stripped or anonymized. Durations, rates and findings that depend on time (for example "within 60 seconds" reset surges, scans, beaconing and baselines) are not meaningful. Use a capture with its original timestamps.';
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
  const portHints = useMemo(() => portBasedOtHints(report), [report]);
  const findingCount = useMemo(
    () =>
      deriveFindings(report).filter((f) => f.id.startsWith("detector:")).length,
    [report],
  );
  const coverage = coverageView(report);

  const noTraffic = coverage?.insufficient.length;
  const limited = reportLimitSummary(report);
  const unlisted = unlistedFindingsNotice(report);
  const contextNotice = contextMismatchNotice(report);
  const directionNotice = orientationNotice(report);
  const noTimingNotice = timingNotice(report);

  return (
    <section
      id="review-required"
      className="review-required"
      aria-label="Review required"
    >
      <p className="review-required-lead">
        <strong>Review required:</strong> a starting point, not a verdict. Check
        these results against what you expect on your network.
      </p>
      <div className="review-required-cells">
        <div>
          <span>OT/ICS protocols seen: was each expected?</span>
          {protocols.length > 0 ? (
            protocols.map((item) => (
              <strong key={item.name} className="review-required-protocol">
                <PivotValue
                  filter={{
                    key: "service",
                    value: item.name,
                    label: "Service",
                  }}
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
          ) : portHints.length === 0 ? (
            <strong>
              None identified (check the capture point if you expected some)
            </strong>
          ) : null}
          {portHints.length > 0 && (
            <>
              <small className="review-required-hint">
                {protocols.length > 0
                  ? "Also on well-known OT ports (Zeek did not identify the protocol):"
                  : "None identified by Zeek, but these well-known OT ports carry traffic:"}
              </small>
              {portHints.map((hint) => (
                <strong key={hint.service} className="review-required-protocol">
                  <PivotValue
                    filter={{
                      key: "service",
                      value: hint.service,
                      label: "Service",
                    }}
                    filters={filters}
                    onFilter={onFilter ?? (() => undefined)}
                  >
                    {hint.service}
                  </PivotValue>
                  {` · ${hint.label} (by port only) · ${hint.connections.toLocaleString()} connection${hint.connections === 1 ? "" : "s"}`}
                  {hint.hosts ? ` · ${hint.hosts.toLocaleString()} hosts` : ""}
                </strong>
              ))}
            </>
          )}
        </div>
        <div>
          <span>Detector findings</span>
          <strong>
            {findingCount.toLocaleString()} to review, each may need
            corroboration
          </strong>
        </div>
        {noTimingNotice && (
          <div className="review-required-limits">
            <span>Capture timing is missing</span>
            <strong>{noTimingNotice}</strong>
          </div>
        )}
        {directionNotice && (
          <div className="review-required-limits">
            <span>Some connection directions were corrected</span>
            <strong>{directionNotice}</strong>
          </div>
        )}
        {contextNotice && (
          <div className="review-required-limits">
            <span>Detection Context may not match this capture</span>
            <strong>{contextNotice}</strong>
          </div>
        )}
        {limited.length > 0 && (
          <div className="review-required-limits">
            <span>
              This capture is very large, so some lists show only the most
              relevant entries
            </span>
            <strong>
              {limited.join(" · ")}. Totals, counts and detector results cover
              the whole capture.
            </strong>
            {unlisted && (
              <small className="review-required-hint">{unlisted}</small>
            )}
          </div>
        )}
        {coverage && (
          <div>
            <span>Selected modules with no relevant traffic</span>
            <strong>
              {(noTraffic ?? 0).toLocaleString()}, expected for protocols you do
              not use (see Detector Coverage)
            </strong>
          </div>
        )}
      </div>
    </section>
  );
};

export default ReviewRequiredPanel;
