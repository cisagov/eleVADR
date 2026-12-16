import { DetectionConfigurationProfile, ValidationIssue } from "./types";

export function isIpv4(value: string): boolean {
  const parts = value.trim().split(".");
  return (
    parts.length === 4 &&
    parts.every(
      (part) =>
        /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255,
    )
  );
}

export function isIpv6(value: string): boolean {
  const text = value.trim();
  return text.includes(":") && /^[0-9a-f:]+$/i.test(text) && text.length >= 2;
}

export function isIp(value: string): boolean {
  return isIpv4(value) || isIpv6(value);
}

export function isHostname(value: string): boolean {
  const text = value.trim();
  if (!text || text.length > 253) return false;
  return text
    .split(".")
    .every(
      (label) =>
        label.length > 0 &&
        label.length <= 63 &&
        /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label),
    );
}

export function isIpOrHostname(value: string): boolean {
  return isIp(value) || isHostname(value);
}

export function isCidr(value: string): boolean {
  const [address, prefixRaw, extra] = value.trim().split("/");
  if (
    extra !== undefined ||
    prefixRaw === undefined ||
    !/^\d+$/.test(prefixRaw)
  )
    return false;
  const prefix = Number(prefixRaw);
  return (
    (isIpv4(address) && prefix >= 0 && prefix <= 32) ||
    (isIpv6(address) && prefix >= 0 && prefix <= 128)
  );
}

export function isDestination(value: string): boolean {
  const text = value.trim();
  return isIpOrHostname(text) || isCidr(text);
}

export function normalizeMac(value: string): string | undefined {
  const compact = value
    .trim()
    .toLowerCase()
    .replace(/[^0-9a-f]/g, "");
  if (!/^[0-9a-f]{12}$/.test(compact)) return undefined;
  return compact.match(/.{2}/g)?.join(":");
}
export function isMac(value: string): boolean {
  return Boolean(normalizeMac(value));
}

export function isValidPort(value: number | undefined): boolean {
  return (
    value === undefined ||
    (Number.isInteger(value) && value >= 1 && value <= 65535)
  );
}
export function isValidVlan(value: number | null | undefined): boolean {
  return (
    value === undefined ||
    value === null ||
    (Number.isInteger(value) && value >= 0 && value <= 4095)
  );
}

function duplicates(values: string[]): Set<string> {
  const seen = new Set<string>();
  const duplicate = new Set<string>();
  values.forEach((raw) => {
    const value = raw.trim().toLowerCase();
    if (!value) return;
    if (seen.has(value)) duplicate.add(value);
    else seen.add(value);
  });
  return duplicate;
}

export function validateProfile(
  profile: DetectionConfigurationProfile,
): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  if (!profile.name.trim())
    issues.push({
      path: "name",
      message: "Profile Name is required.",
      severity: "error",
    });

  const segmentKeys = duplicates(profile.segments.map((item) => item.cidr));
  profile.segments.forEach((item, index) => {
    if (!item.cidr.trim())
      issues.push({
        path: `segments.${item.id}.cidr`,
        message: "CIDR is required.",
        severity: "error",
      });
    else if (!isCidr(item.cidr))
      issues.push({
        path: `segments.${item.id}.cidr`,
        message: "Enter a valid IPv4 or IPv6 CIDR.",
        severity: "error",
      });
    if (!isValidVlan(item.vlanId))
      issues.push({
        path: `segments.${item.id}.vlanId`,
        message: "VLAN must be between 0 and 4095.",
        severity: "error",
      });
    if (segmentKeys.has(item.cidr.trim().toLowerCase()))
      issues.push({
        path: `segments.${item.id}.cidr`,
        message: "Duplicate network segment CIDR.",
        severity: "error",
      });
    if (!item.name.trim())
      issues.push({
        path: `segments.${item.id}.name`,
        message: `Segment ${index + 1} needs a name.`,
        severity: "warning",
      });
  });

  const assetKeys = duplicates(profile.assets.map((item) => item.ip));
  profile.assets.forEach((item) => {
    if (!item.ip.trim())
      issues.push({
        path: `assets.${item.id}.ip`,
        message: "IP address is required.",
        severity: "error",
      });
    else if (!isIp(item.ip))
      issues.push({
        path: `assets.${item.id}.ip`,
        message: "Enter a valid IPv4 or IPv6 address.",
        severity: "error",
      });
    if (assetKeys.has(item.ip.trim().toLowerCase()))
      issues.push({
        path: `assets.${item.id}.ip`,
        message: "Duplicate asset IP address.",
        severity: "error",
      });
    item.macAddresses.forEach((mac, i) => {
      if (!isMac(mac))
        issues.push({
          path: `assets.${item.id}.macAddresses.${i}`,
          message: "Enter a valid 48-bit MAC address.",
          severity: "error",
        });
    });
    if (duplicates(item.macAddresses).size)
      issues.push({
        path: `assets.${item.id}.macAddresses`,
        message: "Duplicate MAC address on this asset.",
        severity: "error",
      });
  });

  const infrastructureKeys = duplicates(
    profile.infrastructure.map((item) => `${item.kind}|${item.value}`),
  );
  profile.infrastructure.forEach((item) => {
    if (!item.value.trim())
      issues.push({
        path: `infrastructure.${item.id}.value`,
        message: "IP/host is required.",
        severity: "error",
      });
    else if (!isIpOrHostname(item.value))
      issues.push({
        path: `infrastructure.${item.id}.value`,
        message: "Enter a valid IP address or hostname.",
        severity: "error",
      });
    if (
      infrastructureKeys.has(`${item.kind}|${item.value}`.trim().toLowerCase())
    )
      issues.push({
        path: `infrastructure.${item.id}.value`,
        message: "Duplicate trusted infrastructure entry.",
        severity: "error",
      });
  });

  const pairKeys = duplicates(
    profile.communicationPairs.map(
      (item) =>
        `${item.sourceIp}|${item.destinationIp}|${item.protocol || ""}|${item.destinationPort ?? ""}|${item.service || ""}`,
    ),
  );
  profile.communicationPairs.forEach((item) => {
    if (!isIp(item.sourceIp))
      issues.push({
        path: `pairs.${item.id}.sourceIp`,
        message: "Enter a valid source IP address.",
        severity: "error",
      });
    if (!isIp(item.destinationIp))
      issues.push({
        path: `pairs.${item.id}.destinationIp`,
        message: "Enter a valid destination IP address.",
        severity: "error",
      });
    if (!isValidPort(item.destinationPort))
      issues.push({
        path: `pairs.${item.id}.destinationPort`,
        message: "Port must be between 1 and 65535.",
        severity: "error",
      });
    const key =
      `${item.sourceIp}|${item.destinationIp}|${item.protocol || ""}|${item.destinationPort ?? ""}|${item.service || ""}`
        .trim()
        .toLowerCase();
    if (pairKeys.has(key))
      issues.push({
        path: `pairs.${item.id}.duplicate`,
        message: "Duplicate communication pair.",
        severity: "error",
      });
  });

  const segmentNames = new Set(
    profile.segments
      .flatMap((x) => [
        x.name.trim().toLowerCase(),
        x.cidr.trim().toLowerCase(),
      ])
      .filter(Boolean),
  );
  const segmentPairKeys = duplicates(
    profile.allowedSegmentPairs.map(
      (x) => `${x.sourceSegment}|${x.destinationSegment}`,
    ),
  );
  profile.allowedSegmentPairs.forEach((item) => {
    if (!item.sourceSegment.trim())
      issues.push({
        path: `segmentPairs.${item.id}.sourceSegment`,
        message: "Source segment is required.",
        severity: "error",
      });
    if (!item.destinationSegment.trim())
      issues.push({
        path: `segmentPairs.${item.id}.destinationSegment`,
        message: "Destination segment is required.",
        severity: "error",
      });
    if (
      item.sourceSegment.trim() &&
      !segmentNames.has(item.sourceSegment.trim().toLowerCase())
    )
      issues.push({
        path: `segmentPairs.${item.id}.sourceSegment`,
        message:
          "Source segment does not match a configured segment name or CIDR.",
        severity: "warning",
      });
    if (
      item.destinationSegment.trim() &&
      !segmentNames.has(item.destinationSegment.trim().toLowerCase())
    )
      issues.push({
        path: `segmentPairs.${item.id}.destinationSegment`,
        message:
          "Destination segment does not match a configured segment name or CIDR.",
        severity: "warning",
      });
    if (
      segmentPairKeys.has(
        `${item.sourceSegment}|${item.destinationSegment}`.toLowerCase(),
      )
    )
      issues.push({
        path: `segmentPairs.${item.id}.duplicate`,
        message: "Duplicate segment communication exception.",
        severity: "error",
      });
  });

  const controlKeys = duplicates(
    profile.authorizedControlActions.map(
      (x) =>
        `${x.protocol}|${x.source}|${x.destination}|${x.allowedOperations.join(";")}|${x.allowedFunctionCodes.join(";")}`,
    ),
  );
  profile.authorizedControlActions.forEach((item) => {
    if (!isDestination(item.source))
      issues.push({
        path: `controlActions.${item.id}.source`,
        message: "Enter a valid source IP, hostname, or CIDR.",
        severity: "error",
      });
    if (!isDestination(item.destination))
      issues.push({
        path: `controlActions.${item.id}.destination`,
        message: "Enter a valid destination IP, hostname, or CIDR.",
        severity: "error",
      });
    if (!item.allowedOperations.length && !item.allowedFunctionCodes.length)
      issues.push({
        path: `controlActions.${item.id}.authorization`,
        message: "Specify at least one allowed operation or function code.",
        severity: "warning",
      });
    if (
      controlKeys.has(
        `${item.protocol}|${item.source}|${item.destination}|${item.allowedOperations.join(";")}|${item.allowedFunctionCodes.join(";")}`.toLowerCase(),
      )
    )
      issues.push({
        path: `controlActions.${item.id}.duplicate`,
        message: "Duplicate authorized control-action rule.",
        severity: "error",
      });
  });

  const ignoredKeys = duplicates(profile.allowedHosts);
  profile.allowedHosts.forEach((item, index) => {
    if (!isIpOrHostname(item))
      issues.push({
        path: `allowedHosts.${index}`,
        message: "Enter a valid IP address or hostname.",
        severity: "error",
      });
    if (ignoredKeys.has(item.trim().toLowerCase()))
      issues.push({
        path: `allowedHosts.${index}`,
        message: "Duplicate ignored host.",
        severity: "error",
      });
  });

  const destinationKeys = duplicates(profile.approvedExternalDestinations);
  profile.approvedExternalDestinations.forEach((item, index) => {
    if (!isDestination(item))
      issues.push({
        path: `externalDestinations.${index}`,
        message: "Enter a valid IP address, hostname, or CIDR.",
        severity: "error",
      });
    if (destinationKeys.has(item.trim().toLowerCase()))
      issues.push({
        path: `externalDestinations.${index}`,
        message: "Duplicate external destination.",
        severity: "error",
      });
  });
  return describeIssues(profile, issues);
}

export type PairFilter =
  | "all"
  | "no-port"
  | "bad-port"
  | "no-protocol"
  | "no-service"
  | "invalid"
  | "duplicate";

const PORTLESS_PROTOCOLS = new Set([
  "icmp",
  "icmpv6",
  "ipv6-icmp",
  "igmp",
  "arp",
]);

/** True when an observed communication lacks a destination port that its protocol would normally have. */
export function lacksPort(pair: {
  protocol?: string;
  destinationPort?: number | null;
}): boolean {
  const protocol = (pair.protocol || "").trim().toLowerCase();
  if (PORTLESS_PROTOCOLS.has(protocol)) return false;
  return (
    pair.destinationPort === undefined ||
    pair.destinationPort === null ||
    Number.isNaN(pair.destinationPort)
  );
}

/** A port that is present but outside 1 to 65535. Port 0 is invalid, as is anything above 65535. */
export function hasInvalidPort(pair: {
  destinationPort?: number | null;
}): boolean {
  const port = pair.destinationPort;
  if (port === undefined || port === null) return false;
  return !isValidPort(port);
}

export function pairMatchesFilter(
  pair: {
    id: string;
    protocol?: string;
    service?: string;
    destinationPort?: number | null;
  },
  filter: PairFilter,
  issues: ValidationIssue[],
): boolean {
  switch (filter) {
    case "all":
      return true;
    case "no-port":
      return lacksPort(pair);
    case "bad-port":
      return hasInvalidPort(pair);
    case "no-protocol":
      return !(pair.protocol || "").trim();
    case "no-service":
      return !(pair.service || "").trim();
    case "invalid":
      return issues.some(
        (x) =>
          x.severity === "error" &&
          x.path.startsWith(`pairs.${pair.id}.`) &&
          !x.path.endsWith(".duplicate"),
      );
    case "duplicate":
      return issues.some((x) => x.path === `pairs.${pair.id}.duplicate`);
  }
}

type ViewPair = {
  id: string;
  sourceIp?: string;
  destinationIp?: string;
  protocol?: string;
  service?: string;
  destinationPort?: number | null;
};

/** Ids of the communications a filter and search show right now. Null means "no filter: show everything". */
export function pairsInView(
  pairs: ViewPair[],
  filter: PairFilter,
  query: string,
  issues: ValidationIssue[],
): Set<string> | null {
  const q = query.trim().toLowerCase();
  if (filter === "all" && !q) return null;
  return new Set(
    pairs
      .filter((x) => pairMatchesFilter(x, filter, issues))
      .filter(
        (x) =>
          !q ||
          `${x.sourceIp ?? ""} ${x.destinationIp ?? ""} ${x.protocol || ""} ${x.destinationPort ?? ""} ${x.service || ""}`
            .toLowerCase()
            .includes(q),
      )
      .map((x) => x.id),
  );
}

export interface IssueGroup {
  /** For communication problems: the Observed Communications filter that lists exactly these entries. */
  pairFilter?: PairFilter;
  message: string;
  severity: "error" | "warning";
  tab?: string;
  tabLabel?: string;
  /** Description of each affected entry, with the offending value when known. */
  items: string[];
}

function pairFilterFor(issue: ValidationIssue): PairFilter | undefined {
  const [group, , field] = issue.path.split(".");
  if (group !== "pairs") return undefined;
  if (field === "destinationPort") return "bad-port";
  if (field === "duplicate") return "duplicate";
  return "invalid";
}

/** Groups issues with the same message and tab, so 35 identical errors read as one problem. */
export function groupIssues(issues: ValidationIssue[]): IssueGroup[] {
  const groups = new Map<string, IssueGroup>();
  for (const issue of issues) {
    const key = `${issue.severity}|${issue.tab ?? ""}|${issue.message}`;
    const group = groups.get(key) ?? {
      message: issue.message,
      severity: issue.severity,
      tab: issue.tab,
      tabLabel: issue.tabLabel,
      pairFilter: pairFilterFor(issue),
      items: [],
    };
    if (issue.item) {
      const text =
        issue.value !== undefined && issue.value !== ""
          ? `${issue.item}: entered "${issue.value}"`
          : issue.item;
      if (!group.items.includes(text)) group.items.push(text);
    }
    groups.set(key, group);
  }
  return [...groups.values()].sort(
    (a, b) =>
      (a.severity === b.severity ? 0 : a.severity === "error" ? -1 : 1) ||
      b.items.length - a.items.length,
  );
}

const ISSUE_TABS: Record<string, { tab: string; label: string; noun: string }> =
  {
    segments: {
      tab: "segments",
      label: "Network Segments",
      noun: "Network segment",
    },
    assets: { tab: "assets", label: "Asset Inventory", noun: "Asset" },
    infrastructure: {
      tab: "infrastructure",
      label: "Trusted Infrastructure",
      noun: "Trusted infrastructure entry",
    },
    pairs: {
      tab: "communications",
      label: "Observed Communications",
      noun: "Communication",
    },
    segmentPairs: {
      tab: "segmentPairs",
      label: "Segment Exceptions",
      noun: "Segment exception",
    },
    controlActions: {
      tab: "controlActions",
      label: "Control Authorization",
      noun: "Control authorization",
    },
    allowedHosts: {
      tab: "ignoredHosts",
      label: "Global Suppressions",
      noun: "Suppressed host",
    },
    externalDestinations: {
      tab: "externalDestinations",
      label: "Approved External Destinations",
      noun: "Approved external destination",
    },
  };

/** Adds which entry, which value and which tab to each issue, so it can be found and fixed. */
function describeIssues(
  profile: DetectionConfigurationProfile,
  issues: ValidationIssue[],
): ValidationIssue[] {
  return issues.map((issue) => {
    const [group, key, field] = issue.path.split(".");
    const info = ISSUE_TABS[group];
    if (!info) return issue;
    let item = info.noun;
    let value: string | undefined;
    const byId = <T extends { id: string }>(rows: T[]) =>
      rows.find((row) => row.id === key);
    if (group === "segments") {
      const row = byId(profile.segments);
      if (row) {
        item = `${info.noun} "${row.name || "(unnamed)"}" (${row.cidr || "no CIDR"})`;
        if (field === "vlanId") value = String(row.vlanId);
        if (field === "cidr") value = row.cidr;
      }
    } else if (group === "assets") {
      const row = byId(profile.assets);
      if (row) {
        item = `${info.noun} ${row.ip || row.hostname || "(blank)"}${row.hostname && row.ip ? ` (${row.hostname})` : ""}`;
        if (field === "ip") value = row.ip;
      }
    } else if (group === "infrastructure") {
      const row = byId(profile.infrastructure);
      if (row) {
        item = `${info.noun} ${row.kind.toUpperCase()} ${row.value || "(blank)"}`;
        value = row.value;
      }
    } else if (group === "pairs") {
      const row = byId(profile.communicationPairs);
      if (row) {
        item = `${info.noun} ${row.sourceIp || "?"} \u2192 ${row.destinationIp || "?"}${row.protocol ? ` (${row.protocol})` : ""}`;
        if (field === "destinationPort") value = String(row.destinationPort);
        if (field === "sourceIp") value = row.sourceIp;
        if (field === "destinationIp") value = row.destinationIp;
      }
    } else if (group === "segmentPairs") {
      const row = byId(profile.allowedSegmentPairs);
      if (row)
        item = `${info.noun} ${row.sourceSegment || "?"} \u2192 ${row.destinationSegment || "?"}`;
    } else if (group === "controlActions") {
      const row = byId(profile.authorizedControlActions);
      if (row)
        item = `${info.noun} ${row.protocol} ${row.source || "?"} \u2192 ${row.destination || "?"}`;
    } else if (group === "allowedHosts") {
      value = profile.allowedHosts[Number(key)];
      item = `${info.noun} ${value ?? ""}`.trim();
    } else if (group === "externalDestinations") {
      value = profile.approvedExternalDestinations[Number(key)];
      item = `${info.noun} ${value ?? ""}`.trim();
    }
    return { ...issue, item, value, tab: info.tab, tabLabel: info.label };
  });
}

export function firstIssueFor(
  issues: ValidationIssue[],
  path: string,
): string | undefined {
  return issues.find(
    (issue) =>
      issue.severity === "error" &&
      (issue.path === path || issue.path.startsWith(`${path}.`)),
  )?.message;
}
