import type { Device, ElevadrReport, Modules } from "../types/Report";

export const CURRENT_REPORT_VERSION = "2.0.0";
export const SUPPORTED_REPORT_MAJOR_VERSION = "2";

export interface ReportCompatibilityResult {
  report: ElevadrReport;
  warnings: string[];
  migrated: boolean;
  sourceVersion: string;
}

type JsonRecord = Record<string, unknown>;

const record = (value: unknown): JsonRecord =>
  value && typeof value === "object" && !Array.isArray(value)
    ? (value as JsonRecord)
    : {};
const array = <T = unknown>(value: unknown): T[] =>
  Array.isArray(value) ? (value as T[]) : [];
const stringValue = (value: unknown, fallback = ""): string =>
  typeof value === "string" && value.trim() ? value : fallback;
const numberValue = (value: unknown, fallback = 0): number => {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
};

const first = (source: JsonRecord, ...keys: string[]): unknown => {
  for (const key of keys) {
    if (source[key] !== undefined && source[key] !== null) return source[key];
  }
  return undefined;
};

function defaultModules(): Modules {
  return {
    service_panel: {
      num_known_services: 0,
      num_ot_services: 0,
      num_risky_services: 0,
      num_unknown_services: 0,
    },
    device_panel: {
      hosts: 0,
      ot_hosts: 0,
      it_hosts: 0,
      edge_hosts: 0,
      ot_cross_segment: 0,
    },
    service_risk_breakdown_panel: {
      risk_category_counts: {},
      risk_category_services: {},
    },
    service_count_panel: {
      service_count: 0,
      service_connections_count: { known_services: [], unknown_services: {} },
    },
    connection_success_panel: {
      summary: { successful_count: 0, unsuccessful_count: 0, by_state: {} },
      connections: [],
    },
    suspicious_outbound_connections_panel: [],
    ot_cross_segment_lines_panel: {
      lines: [],
      subnet_pair_counts: [],
      dst_subnet_counts: [],
      ot_device_counts: [],
    },
    ot_devices: [],
    it_devices: [],
    edge_devices: [],
    ot_services: [],
  };
}

function normalizeModules(value: unknown, warnings: string[]): Modules {
  const source = record(value);
  const defaults = defaultModules();

  const servicePanel = record(first(source, "service_panel", "servicePanel"));
  const devicePanel = record(first(source, "device_panel", "devicePanel"));
  const riskPanel = record(
    first(source, "service_risk_breakdown_panel", "serviceRiskBreakdownPanel"),
  );
  const countPanel = record(
    first(source, "service_count_panel", "serviceCountPanel"),
  );
  const connectionPanel = record(
    first(source, "connection_success_panel", "connectionSuccessPanel"),
  );
  const connectionSummary = record(connectionPanel.summary);
  const crossPanel = record(
    first(source, "ot_cross_segment_lines_panel", "otCrossSegmentLinesPanel"),
  );

  const normalized: Modules = {
    service_panel: {
      num_known_services: numberValue(
        first(servicePanel, "num_known_services", "numKnownServices"),
      ),
      num_ot_services: numberValue(
        first(servicePanel, "num_ot_services", "numOtServices"),
      ),
      num_risky_services: numberValue(
        first(servicePanel, "num_risky_services", "numRiskyServices"),
      ),
      num_unknown_services: numberValue(
        first(servicePanel, "num_unknown_services", "numUnknownServices"),
      ),
    },
    device_panel: {
      hosts: numberValue(devicePanel.hosts),
      ...(devicePanel.observed_hosts !== undefined &&
      Number.isFinite(Number(devicePanel.observed_hosts))
        ? { observed_hosts: numberValue(devicePanel.observed_hosts) }
        : {}),
      ...(devicePanel.inventory_only_hosts !== undefined &&
      Number.isFinite(Number(devicePanel.inventory_only_hosts))
        ? {
            inventory_only_hosts: numberValue(devicePanel.inventory_only_hosts),
          }
        : {}),
      ot_hosts: numberValue(first(devicePanel, "ot_hosts", "otHosts")),
      it_hosts: numberValue(first(devicePanel, "it_hosts", "itHosts")),
      edge_hosts: numberValue(first(devicePanel, "edge_hosts", "edgeHosts")),
      ot_cross_segment: numberValue(
        first(devicePanel, "ot_cross_segment", "otCrossSegment"),
      ),
    },
    service_risk_breakdown_panel: {
      risk_category_counts: record(
        first(riskPanel, "risk_category_counts", "riskCategoryCounts"),
      ) as Record<string, number>,
      risk_category_services: record(
        first(riskPanel, "risk_category_services", "riskCategoryServices"),
      ) as Record<string, string[]>,
    },
    service_count_panel: {
      service_count: numberValue(
        first(countPanel, "service_count", "serviceCount"),
      ),
      service_connections_count: (() => {
        const raw = record(
          first(
            countPanel,
            "service_connections_count",
            "serviceConnectionsCount",
          ),
        );
        return {
          known_services: array(
            first(raw, "known_services", "knownServices"),
          ) as Modules["service_count_panel"]["service_connections_count"]["known_services"],
          unknown_services: record(
            first(raw, "unknown_services", "unknownServices"),
          ) as Record<string, number>,
          ...(Object.keys(
            record(
              first(
                raw,
                "unanswered_probe_services",
                "unansweredProbeServices",
              ),
            ),
          ).length > 0
            ? {
                unanswered_probe_services: record(
                  first(
                    raw,
                    "unanswered_probe_services",
                    "unansweredProbeServices",
                  ),
                ) as Record<string, number>,
              }
            : {}),
        };
      })(),
    },
    connection_success_panel: {
      summary: {
        successful_count: numberValue(
          first(connectionSummary, "successful_count", "successfulCount"),
        ),
        unsuccessful_count: numberValue(
          first(connectionSummary, "unsuccessful_count", "unsuccessfulCount"),
        ),
        ...(Number.isFinite(
          Number(
            first(
              connectionSummary,
              "unique_connection_count",
              "uniqueConnectionCount",
            ),
          ),
        ) &&
        first(
          connectionSummary,
          "unique_connection_count",
          "uniqueConnectionCount",
        ) !== undefined
          ? {
              unique_connection_count: numberValue(
                first(
                  connectionSummary,
                  "unique_connection_count",
                  "uniqueConnectionCount",
                ),
              ),
            }
          : {}),
        by_state: record(
          first(connectionSummary, "by_state", "byState"),
        ) as Record<string, number>,
      },
      connections: array(
        connectionPanel.connections,
      ) as Modules["connection_success_panel"]["connections"],
    },
    suspicious_outbound_connections_panel: array(
      first(
        source,
        "suspicious_outbound_connections_panel",
        "suspiciousOutboundConnectionsPanel",
      ),
    ) as Modules["suspicious_outbound_connections_panel"],
    ot_cross_segment_lines_panel: {
      lines: array(
        crossPanel.lines,
      ) as Modules["ot_cross_segment_lines_panel"]["lines"],
      subnet_pair_counts: array(
        first(crossPanel, "subnet_pair_counts", "subnetPairCounts"),
      ) as Modules["ot_cross_segment_lines_panel"]["subnet_pair_counts"],
      dst_subnet_counts: array(
        first(crossPanel, "dst_subnet_counts", "dstSubnetCounts"),
      ) as Modules["ot_cross_segment_lines_panel"]["dst_subnet_counts"],
      ot_device_counts: array(
        first(crossPanel, "ot_device_counts", "otDeviceCounts"),
      ) as Modules["ot_cross_segment_lines_panel"]["ot_device_counts"],
    },
    ot_devices: array(
      first(source, "ot_devices", "otDevices"),
    ) as Modules["ot_devices"],
    it_devices: array(
      first(source, "it_devices", "itDevices"),
    ) as Modules["it_devices"],
    edge_devices: array(
      first(source, "edge_devices", "edgeDevices"),
    ) as Modules["edge_devices"],
    ot_services: array(
      first(source, "ot_services", "otServices"),
    ) as Modules["ot_services"],
  };

  repairServiceGroups(normalized);
  capDeviceServiceLists(normalized, warnings);

  const requiredKeys = Object.keys(defaults) as (keyof Modules)[];
  for (const key of requiredKeys) {
    if (source[key] === undefined && source[toCamelCase(key)] === undefined) {
      warnings.push(
        `Missing modules.${key}; using an empty compatibility default.`,
      );
    }
  }
  return normalized;
}

// Services Zeek could not name look like "tcp/4444", "udp/5353" or "unknown".
const UNNAMED_SERVICE = /^(tcp\/|udp\/|unknown)/;

/**
 * Reports written by older builds listed unnamed services (tcp/4444, ...) under "known" and then counted them
 * again as "unknown", so the Services total (known + unknown) counted them twice and "known" included them.
 * Signature: unnamed names inside the known list while the unknown group is empty. They are moved to the unknown
 * group and the counts recomputed. Reports in the current layout never match, so this changes nothing for them.
 */
function repairServiceGroups(modules: Modules): void {
  const grouped = modules.service_count_panel.service_connections_count;
  if (Object.keys(grouped.unknown_services).length > 0) return;
  const unnamed = grouped.known_services.filter((service) =>
    UNNAMED_SERVICE.test(String(service.name)),
  );
  if (unnamed.length === 0) return;
  const named = grouped.known_services.filter(
    (service) => !UNNAMED_SERVICE.test(String(service.name)),
  );
  const unknown: Record<string, number> = {};
  for (const service of unnamed) {
    const name = String(service.name);
    unknown[name] = (unknown[name] ?? 0) + numberValue(service.count);
  }
  grouped.known_services = named;
  grouped.unknown_services = unknown;
  const namedCount = new Set(named.map((service) => String(service.name))).size;
  const unknownCount = Object.keys(unknown).length;
  modules.service_panel.num_known_services = namedCount;
  modules.service_panel.num_unknown_services = unknownCount;
  modules.service_count_panel.service_count = namedCount + unknownCount;
}

function toCamelCase(value: string): string {
  return value.replace(/_([a-z])/g, (_match, letter: string) =>
    letter.toUpperCase(),
  );
}

export function normalizeElevadrReport(
  value: unknown,
): ReportCompatibilityResult {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid eleVADR JSON report: expected a JSON object.");
  }
  const source = value as JsonRecord;
  const sourceVersion = stringValue(
    first(source, "report_version", "reportVersion"),
    "legacy-unversioned",
  );
  const major =
    sourceVersion === "legacy-unversioned" ? "1" : sourceVersion.split(".")[0];
  if (!new Set(["1", "2"]).has(major)) {
    throw new Error(
      `Unsupported eleVADR report version '${sourceVersion}'. Supported report families are v1 and v2.`,
    );
  }

  const executiveSummary = record(
    first(source, "executive_summary", "executiveSummary"),
  );
  const modulesValue = source.modules;
  if (
    !modulesValue ||
    typeof modulesValue !== "object" ||
    Array.isArray(modulesValue)
  ) {
    throw new Error(
      "Invalid eleVADR JSON report: the report is missing a modules object.",
    );
  }

  const warnings: string[] = [];
  const reportId = stringValue(
    first(source, "report_id", "reportId"),
    `legacy-${Date.now()}`,
  );
  if (!first(source, "report_id", "reportId"))
    warnings.push(
      "Report ID was missing; a temporary compatibility ID was assigned.",
    );
  if (Object.keys(executiveSummary).length === 0)
    warnings.push("Executive summary was missing or empty.");

  const archInsights = record(first(source, "arch_insights", "archInsights"));
  const compatibility = {
    source_report_version: sourceVersion,
    normalized_report_version: CURRENT_REPORT_VERSION,
    migrated:
      major !== SUPPORTED_REPORT_MAJOR_VERSION ||
      source.report_version === undefined,
    warnings,
  };

  const report = {
    ...source,
    report_version: CURRENT_REPORT_VERSION,
    report_id: reportId,
    executive_summary: executiveSummary as Record<string, string>,
    modules: normalizeModules(modulesValue, warnings),
    arch_insights: { ...archInsights, report_compatibility: compatibility },
  } as unknown as ElevadrReport;

  return {
    report,
    warnings,
    migrated: compatibility.migrated,
    sourceVersion,
  };
}

export function isCurrentReportVersion(version?: string): boolean {
  return (
    typeof version === "string" &&
    version.split(".")[0] === SUPPORTED_REPORT_MAJOR_VERSION
  );
}

/** The most service names kept on one device. Reports made before the report builder capped them can list tens of thousands. */
export const MAX_DEVICE_SERVICE_NAMES = 500;
const UNNAMED_WITH_PORT = /^(?:tcp|udp)\/\d+$/;

/**
 * A scan makes every target "receive" tens of thousands of distinct ports, and older reports listed all of them on each
 * device. Rendering that many names per table cell exhausts a browser's memory, so a list longer than the cap is cut:
 * services Zeek named come first, then the rest, and the device keeps the count of what there was.
 */
function capDeviceServiceLists(modules: Modules, warnings: string[]): void {
  let cut = 0;
  const cap = (
    device: Device,
    listKey: "incoming_services" | "sent_services",
  ) => {
    const names = device[listKey];
    if (!Array.isArray(names) || names.length <= MAX_DEVICE_SERVICE_NAMES)
      return;
    const totalKey = `${listKey}_total` as
      | "incoming_services_total"
      | "sent_services_total";
    const total = Number(device[totalKey]);
    device[totalKey] =
      Number.isFinite(total) && total > names.length ? total : names.length;
    const named = names.filter((name) => !UNNAMED_WITH_PORT.test(name));
    const rest = names.filter((name) => UNNAMED_WITH_PORT.test(name));
    device[listKey] = [...named, ...rest].slice(0, MAX_DEVICE_SERVICE_NAMES);
    cut += 1;
  };
  for (const group of [
    modules.ot_devices,
    modules.it_devices,
    modules.edge_devices,
  ]) {
    for (const device of group ?? []) {
      cap(device, "incoming_services");
      cap(device, "sent_services");
    }
  }
  if (cut > 0)
    warnings.push(
      `${cut} device service list${cut === 1 ? " was" : "s were"} cut to ${MAX_DEVICE_SERVICE_NAMES} names (the report lists far more, usually because of a port scan).`,
    );
}
