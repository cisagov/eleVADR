import type { ElevadrReport } from "../types/Report";

export interface ServiceEntry {
  name: string;
  port: number | null;
  count: number;
}

const UNNAMED_WITH_PORT = /^(?:tcp|udp)\/(\d+)$/;

/** Unnamed services are called "<proto>/<port>"; this gives back the port (null for "unknown" and the like). */
export function unnamedServicePort(name: string): number | null {
  const match = UNNAMED_WITH_PORT.exec(name);
  return match ? Number(match[1]) : null;
}

/** Every service in the report: the named ones, then those Zeek could not name. */
export function allServices(report: ElevadrReport): ServiceEntry[] {
  const grouped = report.modules.service_count_panel.service_connections_count;
  const named = grouped.known_services.map((service) => ({
    name: service.name,
    port: service.port,
    count: service.count,
  }));
  const unnamed = Object.entries(grouped.unknown_services).map(
    ([name, count]) => ({
      name,
      port: unnamedServicePort(name),
      count: Number(count) || 0,
    }),
  );
  return [...named, ...unnamed];
}

/** Unnamed TCP ports that only received unanswered attempts: probes, not services. Not part of allServices. */
export function unansweredProbeServices(report: ElevadrReport): ServiceEntry[] {
  const probes =
    report.modules.service_count_panel.service_connections_count
      .unanswered_probe_services ?? {};
  return Object.entries(probes)
    .map(([name, count]) => ({
      name,
      port: unnamedServicePort(name),
      count: Number(count) || 0,
    }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

/** One service by name from either group, or from the unanswered probes (so a finding's service can still be opened). */
export function findService(
  report: ElevadrReport,
  name: string,
): ServiceEntry | undefined {
  const grouped = report.modules.service_count_panel.service_connections_count;
  const named = grouped.known_services.find((service) => service.name === name);
  if (named) return { name: named.name, port: named.port, count: named.count };
  if (Object.prototype.hasOwnProperty.call(grouped.unknown_services, name)) {
    return {
      name,
      port: unnamedServicePort(name),
      count: Number(grouped.unknown_services[name]) || 0,
    };
  }
  const probes = grouped.unanswered_probe_services;
  if (probes && Object.prototype.hasOwnProperty.call(probes, name)) {
    return {
      name,
      port: unnamedServicePort(name),
      count: Number(probes[name]) || 0,
    };
  }
  return undefined;
}
