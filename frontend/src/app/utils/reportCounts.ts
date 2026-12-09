import type { ElevadrReport } from "../types/Report";

export interface ListLimit {
  total: number;
  listed: number;
}

/** Lists the report builder limited to keep the report loadable, as {total, listed}; null when not limited. */
export function reportLimit(
  report: ElevadrReport,
  name: string,
): ListLimit | null {
  const provenance = report.arch_insights?.analysis_provenance as
    | { report_limits?: Record<string, Partial<ListLimit> | undefined> }
    | undefined;
  const limit = provenance?.report_limits?.[name];
  if (
    !limit ||
    !Number.isFinite(limit.total) ||
    !Number.isFinite(limit.listed)
  ) {
    return null;
  }
  return { total: Number(limit.total), listed: Number(limit.listed) };
}

type ConnectionRow =
  ElevadrReport["modules"]["connection_success_panel"]["connections"][number];

/** One connection is a unique host pair (either direction) plus protocol. */
function connectionKey(connection: ConnectionRow): string | null {
  const src = connection["src_endpoint.ip"];
  const dst = connection["dst_endpoint.ip"];
  if (!src || !dst) return null;
  const protocol =
    connection["connection_info.protocol_name"] ||
    connection["service.name"] ||
    `port:${connection["dst_endpoint.port"] ?? "unknown"}`;
  return `${[src, dst].sort().join("|")}|${protocol}`;
}

export function countUniqueConnections(connections: ConnectionRow[]): number {
  const keys = new Set<string>();
  for (const connection of connections) {
    const key = connectionKey(connection);
    if (key) keys.add(key);
  }
  return keys.size;
}

/**
 * Unique connections in the whole capture. The report builder counts them before it limits the connection
 * list; reports from older builds do not carry that total, so those fall back to counting the listed rows.
 */
export function uniqueConnectionCount(report: ElevadrReport): number {
  const panel = report.modules.connection_success_panel;
  const total = panel.summary?.unique_connection_count;
  if (typeof total === "number" && Number.isFinite(total) && total >= 0)
    return total;
  return countUniqueConnections(panel.connections);
}

/** True when the unique-connection figure can only be counted from a limited list (so it undercounts). */
export function uniqueConnectionsCountedFromLimitedList(
  report: ElevadrReport,
): boolean {
  const total =
    report.modules.connection_success_panel.summary?.unique_connection_count;
  if (typeof total === "number" && Number.isFinite(total)) return false;
  return reportLimit(report, "connections") !== null;
}
