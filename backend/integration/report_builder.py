"""Build the canonical eleVADR v2 JSON report from detector analysis output.

This is isolated reference code for eventual backend incorporation.  The generated
object intentionally matches the same report shape accepted by the existing
frontend JSON loader, so PCAP and JSON workflows converge immediately after
analysis.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import functools
import json
import marshal
import os
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Any, Callable, Iterable, Mapping
from uuid import uuid4




# A capture with hundreds of thousands of connections and tens of thousands of distinct hosts (a flood or a scan) used to
# produce a report of 80 MB or more, which is sent to the browser in one piece and held in memory by both ends. The long
# lists below are therefore limited, keeping the most relevant entries first. Every total, count and detector result is
# still computed over the whole capture. A value of 0 removes a limit.
DEFAULT_MAX_CONNECTIONS = 20_000
DEFAULT_MAX_DEVICES = 5_000
DEFAULT_MAX_PATHS = 2_000
DEFAULT_MAX_FINDINGS_MB = 8
MAX_OMITTED_MODULES_LISTED = 8
PROGRESS_EVERY_ROWS = 25_000
# A device lists the services it used or offered. A scan or a honeypot can make that tens of thousands of names per device, which a
# browser cannot show or even load, so only the busiest are listed and the device says how many there were in all.
MAX_DEVICE_SERVICES = 500
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _limit(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError:
        value = default
    return max(value, 0)


def _stable_json_value(value: Any) -> Any:
    """Normalize mapping key order without changing semantically ordered lists."""
    if isinstance(value, Mapping):
        return {str(key): _stable_json_value(value[key]) for key in sorted(value, key=lambda item: str(item))}
    if isinstance(value, list):
        return [_stable_json_value(item) for item in value]
    if isinstance(value, tuple):
        return [_stable_json_value(item) for item in value]
    return value


def _stable_json_key(value: Any) -> str:
    """Return a deterministic comparison key for JSON-like values."""
    return json.dumps(_stable_json_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


@functools.total_ordering
class _LazyRowKey:
    """The last tie-breaker of a connection's sort key: the row as normalized JSON, built only if it is ever compared.

    Two connections almost never agree on time, uid, addresses, ports, protocol and service, so for a capture with
    hundreds of thousands of rows building this string for every row was most of the time spent making the report.
    The row is kept as compact bytes (a fraction of a dict's memory) and turned back into the string on demand, so
    the order is exactly what comparing the strings up front would give."""

    __slots__ = ("_packed", "_text")

    def __init__(self, row: Mapping[str, Any]) -> None:
        self._text: str | None = None
        try:
            self._packed: bytes | None = marshal.dumps(dict(row))
        except ValueError:  # a value marshal cannot hold: fall back to building the string now
            self._packed = None
            self._text = _stable_json_key(row)

    def _key(self) -> str:
        if self._text is None:
            assert self._packed is not None
            self._text = _stable_json_key(marshal.loads(self._packed))
        return self._text

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _LazyRowKey) and self._key() == other._key()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, _LazyRowKey):
            return NotImplemented
        return self._key() < other._key()

    __hash__ = None  # type: ignore[assignment]


def _connection_sort_key(row: Mapping[str, Any]) -> tuple[Any, ...]:
    timestamp = _float(row.get("timestamp"))
    return (
        timestamp if timestamp is not None else float("inf"),
        _text(row.get("uid")),
        _text(row.get("source_ip")),
        _int(row.get("source_port")),
        _text(row.get("destination_ip")),
        _int(row.get("destination_port")),
        _text(row.get("protocol")),
        _text(row.get("service")),
        _LazyRowKey(row),
    )


# A finding names the services, ports and devices it involves. A detector that lists every one it saw makes a scan into a
# finding with tens of thousands of entries, and every service on it becomes a "service exposure" row in the report. These
# lists are cut to what a reader can use; the finding records how many there were.
MAX_FINDING_LIST_ITEMS = {"services": 50, "ports": 500, "devices": 200, "connection_pairs": 200, "subnets": 100, "flows": 100, "timestamps": 100, "tags": 50}


def _cap_finding_lists(finding: dict[str, Any]) -> dict[str, Any]:
    cut: dict[str, int] = {}
    for name, limit in MAX_FINDING_LIST_ITEMS.items():
        values = finding.get(name)
        if isinstance(values, list) and len(values) > limit:
            cut[name] = len(values)
            finding[name] = values[:limit]
    if cut:
        metadata = dict(finding["metadata"]) if isinstance(finding.get("metadata"), Mapping) else {}
        metadata["truncated_lists"] = cut
        finding["metadata"] = metadata
    return finding


def _stable_module_results(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    stable: list[dict[str, Any]] = []
    for raw in rows:
        row = dict(raw)
        findings = row.get("findings")
        if isinstance(findings, list):
            row["findings"] = sorted((_cap_finding_lists(dict(item)) if isinstance(item, Mapping) else item for item in findings), key=_stable_json_key)
        stable.append(row)
    return sorted(stable, key=lambda row: (_text(row.get("module_id")), _stable_json_key(row)))

def _limit_findings(module_results: list[dict[str, Any]], budget_mb: int) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Keep the findings within a size budget, most severe first and spread across modules.

    Every finding is carried twice in the report (flattened and inside each module result), and a flood can make each
    module emit thousands, which makes the report too large for a browser to load. Under the budget nothing changes.
    Over it, findings are kept in severity order (round-robin across modules within a severity) until the budget is
    used; a module that lost findings records ``findings_total``, and the limit is recorded for the report to state,
    together with what was left out (by severity, and by the detectors that lost the most).
    """
    count = sum(len(r["findings"]) for r in module_results if isinstance(r.get("findings"), list))
    if not budget_mb or count < 500:
        return module_results, None
    budget = budget_mb * 1_000_000
    sized: list[tuple[int, int, int, int, int]] = []
    total_bytes = 0
    for m_index, row in enumerate(module_results):
        findings = row.get("findings")
        if not isinstance(findings, list):
            continue
        for position, item in enumerate(findings):
            size = len(json.dumps(item, separators=(",", ":"), default=str))
            total_bytes += size
            rank = _SEVERITY_RANK.get(_text(item.get("severity") if isinstance(item, Mapping) else "").lower(), 4)
            sized.append((rank, position, m_index, position, size))
    if total_bytes <= budget:
        return module_results, None
    keep: set[tuple[int, int]] = set()
    used = 0
    for _, _, m_index, position, size in sorted(sized):
        if used + size > budget:
            break
        used += size
        keep.add((m_index, position))
    limited: list[dict[str, Any]] = []
    omitted_by_severity: Counter[str] = Counter()
    omitted_by_module: dict[str, Counter[str]] = {}
    for m_index, row in enumerate(module_results):
        findings = row.get("findings")
        if not isinstance(findings, list):
            limited.append(row)
            continue
        new_row = dict(row)
        new_row["findings"] = [item for position, item in enumerate(findings) if (m_index, position) in keep]
        if len(new_row["findings"]) < len(findings):
            new_row["findings_total"] = len(findings)
            module_id = _text(row.get("module_id"), "unknown")
            for position, item in enumerate(findings):
                if (m_index, position) in keep:
                    continue
                severity = _text(item.get("severity") if isinstance(item, Mapping) else "").lower()
                severity = severity if severity in _SEVERITY_RANK else "unrated"
                omitted_by_severity[severity] += 1
                omitted_by_module.setdefault(module_id, Counter())[severity] += 1
        limited.append(new_row)
    ranked_modules = sorted(omitted_by_module.items(), key=lambda item: (-sum(item[1].values()), item[0]))
    return limited, {
        "total": count,
        "listed": len(keep),
        "omitted_by_severity": {name: omitted_by_severity[name] for name in [*_SEVERITY_RANK, "unrated"] if omitted_by_severity[name]},
        "omitted_by_module": [
            {"module_id": module_id, "count": sum(counts.values()), "by_severity": {n: counts[n] for n in [*_SEVERITY_RANK, "unrated"] if counts[n]}}
            for module_id, counts in ranked_modules[:MAX_OMITTED_MODULES_LISTED]
        ],
        "omitted_module_count": len(ranked_modules),
    }


def _text(value: Any, default: str = "") -> str:
    return str(value) if value not in (None, "") else default


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


@functools.lru_cache(maxsize=200_000)
def _public(ip: str) -> bool:
    try:
        obj = ip_address(ip)
        return not (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast)
    except ValueError:
        return False


# Detectors whose logic needs real time: rate or burst windows, baselines that end after some seconds, polling
# intervals, silence thresholds. On a capture where every packet has the same timestamp their findings cannot be
# trusted, so they are marked. Detectors that only compare identities or content are not listed.
TIME_DEPENDENT_MODULES = frozenset({
    "arp_ip_mac_identity_change", "arp_l2_reconnaissance", "bacnet_discovery_anomalies", "beaconing_c2_communication",
    "brute_force_authentication", "controller_communication_jitter", "deprecated_vpn_protocol", "dns_source_drift",
    "encrypted_session_fingerprint_change", "engineering_workstation_control_burst", "enip_cip_write_session_abuses",
    "excessive_broadcast_multicast_ot", "high_fan_in_out", "icmp_data_channel", "ics_protocol_error_spike",
    "llmnr_nbtns_mdns_poisoning_signals", "new_ot_conversation_pair", "new_service_emergence_ot", "ntp_source_drift",
    "ot_asset_gone_silent", "ot_protocol_role_reversal", "plc_rtu_peer_change", "polling_cadence_disruption",
    "port_host_scanning", "remote_access_session_anomaly", "rogue_dhcp_static_ot", "service_disappearance_replacement",
    "tcp_reset_abort_surge",
})

# Services Zeek could not name are reported as "<proto>/<port>" (or "unknown"). They are counted and listed
# separately from named services, so the two groups never overlap.
UNNAMED_SERVICE_PREFIXES = ("tcp/", "udp/", "unknown")
# A TCP attempt in one of these Zeek states was never answered: a probe, not a service.
UNANSWERED_TCP_STATES = frozenset({"S0", "REJ", "RSTOS0", "SH"})


def _service_name(row: Mapping[str, Any]) -> str:
    service = _text(row.get("service"))
    if service and service != "-":
        return service
    if _is_icmp(row):
        return _icmp_service(row)
    port = _int(row.get("destination_port"))
    proto = _text(row.get("protocol"), "tcp")
    return f"{proto}/{port}" if port else proto or "unknown"


# Zeek records an ICMP message's type (and code) in the port fields of conn.log, so they are not ports. Named by the
# message's type, from the originator's side.
_ICMP_V4_TYPES = {
    0: "echo-reply", 3: "destination-unreachable", 4: "source-quench", 5: "redirect", 8: "echo-request", 9: "router-advertisement",
    10: "router-solicitation", 11: "time-exceeded", 12: "parameter-problem", 13: "timestamp-request", 14: "timestamp-reply",
    15: "information-request", 16: "information-reply", 17: "address-mask-request", 18: "address-mask-reply",
}
_ICMP_V6_TYPES = {
    1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 4: "parameter-problem", 128: "echo-request",
    129: "echo-reply", 130: "multicast-listener-query", 131: "multicast-listener-report", 133: "router-solicitation",
    134: "router-advertisement", 135: "neighbor-solicitation", 136: "neighbor-advertisement", 137: "redirect",
}


def _icmp_service(row: Mapping[str, Any]) -> str:
    """``icmp/echo-request``, ``icmp/timestamp-request``, ... or ``icmp/type-N`` for a type with no common name."""
    message_type = _int(row.get("source_port"), -1)
    if message_type < 0:
        return "icmp"
    ipv6 = ":" in _text(row.get("source_ip")) or ":" in _text(row.get("destination_ip"))
    name = (_ICMP_V6_TYPES if ipv6 else _ICMP_V4_TYPES).get(message_type)
    return f"icmp/{name or f'type-{message_type}'}"


def _is_icmp(row: Mapping[str, Any]) -> bool:
    return _text(row.get("protocol")).lower() in {"icmp", "icmp6", "ipv6-icmp"}


def _asset_index(profile: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for raw in profile.get("assets", []) if isinstance(profile.get("assets"), list) else []:
        if not isinstance(raw, Mapping):
            continue
        ip = _text(raw.get("ip"))
        if ip:
            result[ip] = dict(raw)
    return result


def _segment_role_index(profile: Mapping[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in profile.get("segments", []) if isinstance(profile.get("segments"), list) else []:
        if not isinstance(raw, Mapping):
            continue
        name = _text(raw.get("name"))
        role = _text(raw.get("role")).lower()
        if name and role:
            result[name] = role
    return result


def _is_ot_asset(asset: Mapping[str, Any] | None, segment_roles: Mapping[str, str]) -> bool:
    if not asset:
        return False
    # Segment policy is authoritative for report-zone classification when present.
    # Asset labels such as "engineering workstation" are descriptive and should not
    # override an explicitly IT-classified segment.
    segment_name = _text(asset.get("segment"))
    segment_role = _text(segment_roles.get(segment_name)).lower() if segment_name else ""
    if segment_role:
        if segment_role in {"ot", "ics", "control", "control system"} or any(token in segment_role for token in ("industrial", "control", "scada")):
            return True
        if segment_role in {"it", "enterprise", "non-ot", "non ot"} or any(token in segment_role for token in ("enterprise", "corporate", "office", "business")):
            return False

    role = _text(asset.get("role")).lower()
    asset_type = _text(asset.get("assetType")).lower()
    return (
        role == "ot"
        or role.startswith("ot ")
        or any(token in role for token in ("plc", "rtu", "scada", "controller", "control system"))
        or any(token in asset_type for token in ("plc", "hmi", "rtu", "controller", "ics", "ot"))
    )


def _top_services(counts: Mapping[str, int], skip: set[str]) -> tuple[list[str], int]:
    """The services a device used, busiest first and capped, and how many there were in all (not counting ``skip``)."""
    names = [name for name in counts if name not in skip]
    names.sort(key=lambda name: (-counts[name], name))
    return names[:MAX_DEVICE_SERVICES], len(names)


def _device(ip: str, asset: Mapping[str, Any] | None, incoming: Iterable[str], outgoing: Iterable[str], segment_roles: Mapping[str, str]) -> dict[str, Any]:
    return {
        "manufacturer": None,
        "mac": ((asset or {}).get("macAddresses") or [None])[0],
        "ip_addresses": [ip],
        "ipv4_ips": [ip] if ":" not in ip else [],
        "ipv6_ips": [ip] if ":" in ip else [],
        "subnets": [asset.get("segment")] if asset and asset.get("segment") else [],
        "ipv4_subnets": [asset.get("segment")] if asset and asset.get("segment") and ":" not in ip else [],
        "ipv6_subnets": [asset.get("segment")] if asset and asset.get("segment") and ":" in ip else [],
        "incoming_services": sorted(set(incoming)),
        "sent_services": sorted(set(outgoing)),
        "is_ot": _is_ot_asset(asset, segment_roles),
        "is_edge": _public(ip),
    }


def _pending_order(item: tuple[tuple[int, int], tuple[Any, ...], dict[str, Any]]) -> tuple[Any, ...]:
    """Order for choosing which connections to list: the relevance rank, then the time order."""
    return (item[0], item[1])


def _most_relevant_connections(
    rows: list[dict[str, Any]], finding_devices: set[str], ot_services: set[str], cap: int
) -> list[dict[str, Any]]:
    """Keep ``cap`` connections: those involving a host named in a finding or an OT/ICS service first, then the busiest.
    The kept rows stay in their original (time) order."""

    def rank(index: int) -> tuple[int, int, int]:
        row = rows[index]
        relevant = (
            row["src_endpoint.ip"] in finding_devices
            or row["dst_endpoint.ip"] in finding_devices
            or _text(row.get("service.name")).lower() in ot_services
        )
        volume = (row.get("orig_bytes") or 0) + (row.get("resp_bytes") or 0)
        return (0 if relevant else 1, -volume, index)

    keep = sorted(sorted(range(len(rows)), key=rank)[:cap])
    return [rows[index] for index in keep]


def _busiest(rows: list[dict[str, Any]], cap: int) -> list[dict[str, Any]]:
    """Keep ``cap`` paths, in their original order: the busiest path of every source and destination pair first (so no pair
    disappears because another is chattier), then the busiest of what is left."""
    order = sorted(range(len(rows)), key=lambda index: (-int(rows[index].get("count") or 0), index))
    seen_pairs: set[tuple[Any, Any]] = set()
    first: list[int] = []
    rest: list[int] = []
    for index in order:
        pair = (rows[index].get("src_endpoint.ip"), rows[index].get("dst_endpoint.ip"))
        if pair in seen_pairs:
            rest.append(index)
        else:
            seen_pairs.add(pair)
            first.append(index)
    keep = sorted((first + rest)[:cap])
    return [rows[index] for index in keep]


def build_elevadr_report(
    *,
    source_filename: str,
    profile: Mapping[str, Any],
    context: Any,
    module_results: list[dict[str, Any]],
    module_errors: list[dict[str, Any]] | None = None,
    zeek_log_types: Mapping[str, int] | None = None,
    zeek_runtime: str | None = None,
    detector_modules_requested: int | None = None,
    progress: Callable[[str, int | None, str, str | None], None] | None = None,
) -> dict[str, Any]:
    # The connections are read in a single pass and never copied or sorted as a whole, so a capture with millions of
    # connections costs memory only for the totals and for the (limited) list that goes into the report.
    connections = getattr(context, "connections", None)
    if connections is None:
        connections = []
    module_results = _stable_module_results(module_results)
    module_results, findings_limit = _limit_findings(module_results, _limit("ELEVADR_REPORT_MAX_FINDINGS_MB", DEFAULT_MAX_FINDINGS_MB))
    module_errors = sorted((dict(row) for row in (module_errors or [])), key=lambda row: (_text(row.get("moduleId")), _text(row.get("code")), _text(row.get("message")), _stable_json_key(row)))
    asset_by_ip = _asset_index(profile)
    segment_roles = _segment_role_index(profile)

    module_findings: list[dict[str, Any]] = []
    risk_services: defaultdict[str, set[str]] = defaultdict(set)
    for module_result in module_results:
        module_id = _text(module_result.get("module_id"), "unknown")
        findings = module_result.get("findings", [])
        if not isinstance(findings, list):
            continue
        for raw in findings:
            if not isinstance(raw, Mapping):
                continue
            finding = dict(raw)
            finding["module_id"] = module_id
            module_findings.append(finding)
            severity = _text(finding.get("severity"), "informational")
            services = finding.get("services", [])
            if isinstance(services, list):
                for service in services:
                    if service:
                        risk_services[severity].add(str(service))

    limits: dict[str, dict[str, Any]] = {}  # lists that were limited, reported in the provenance
    if findings_limit:
        limits["findings"] = findings_limit
    finding_devices = {str(device) for finding in module_findings for device in (finding.get("devices") or []) if device}
    risky_service_names = {service for values in risk_services.values() for service in values}
    ot_service_names = {"modbus", "dnp3", "s7comm", "enip", "bacnet", "mms", "iec61850"}

    service_counts: Counter[tuple[str, int]] = Counter()
    answered_services: set[str] = set()
    state_counts: Counter[str] = Counter()
    host_incoming: defaultdict[str, Counter[str]] = defaultdict(Counter)
    host_outgoing: defaultdict[str, Counter[str]] = defaultdict(Counter)
    host_traffic: Counter[str] = Counter()
    hosts: set[str] = set(asset_by_ip)
    total_connections = 0
    successful = 0
    unique_connection_keys: set[tuple[str, str]] = set()
    timing_count = 0
    timing_min = timing_max = 0.0
    corrected_connections = 0
    connection_cap = _limit("ELEVADR_REPORT_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS)
    pending: list[tuple[tuple[int, int], tuple[Any, ...], dict[str, Any]]] = []  # (rank, time-order key, row)
    worst_kept: tuple[int, int] | None = None
    # One best-ranked representative per distinct connection (source, destination, service), so a quiet connection is listed
    # even when busier ones fill the limit. Each slot is [records, rank, time-order key, entry].
    # The distinct connections (source, destination, service) that are always listed; by default they share the connection limit.
    unique_cap = _limit("ELEVADR_REPORT_MAX_UNIQUE_CONNECTIONS", connection_cap)
    track_cap = 2 * unique_cap if unique_cap else 0
    edge_slots: dict[tuple[str, str, str], list[Any]] = {}
    untracked_edges: set[tuple[str, str, str]] = set()
    slot_floor: tuple[int, int] | None = None
    outbound_counts: Counter[tuple[str, str, int, str]] = Counter()
    cross_counts: Counter[tuple[str, str, int, str]] = Counter()

    expected_connections = len(connections)
    for row in connections:
        if progress is not None and total_connections and total_connections % PROGRESS_EVERY_ROWS == 0:
            # A capture with hundreds of thousands of connections takes a while here; say so, and let a cancel through.
            progress("building-report", 98, "Building eleVADR JSON report…", f"Summarizing connections: {total_connections:,} of {expected_connections:,}")
        src = _text(row.get("source_ip"))
        dst = _text(row.get("destination_ip"))
        icmp = _is_icmp(row)
        # An ICMP message has no ports (Zeek stores its type and code there), so none are reported for it.
        sport = None if icmp else _int(row.get("source_port")) or None
        dport = None if icmp else _int(row.get("destination_port")) or None
        service = _service_name(row)
        proto = _text(row.get("protocol")) or None
        state = _text(row.get("zeek_state")) or None
        if src:
            hosts.add(src)
            host_outgoing[src][service] += 1
            host_traffic[src] += 1
        if dst:
            hosts.add(dst)
            host_incoming[dst][service] += 1
            host_traffic[dst] += 1
        if dport or icmp:
            service_counts[(service, dport or 0)] += 1
            if not (proto == "tcp" and state in UNANSWERED_TCP_STATES):
                answered_services.add(service)
        if state:
            state_counts[state] += 1
        success = state in {"SF", "S1", "S2", "S3", "OTH"}
        entry = {
            "src_endpoint.ip": src or None,
            "src_endpoint.port": sport,
            "dst_endpoint.ip": dst or None,
            "dst_endpoint.port": dport,
            "service.name": service,
            "connection_info.protocol_name": proto,
            "connection_info.direction_name": "outbound" if src and dst and not _public(src) and _public(dst) else None,
            "duration": _float(row.get("duration")),
            "orig_bytes": _int(row.get("source_bytes")) if row.get("source_bytes") is not None else None,
            "resp_bytes": _int(row.get("destination_bytes")) if row.get("destination_bytes") is not None else None,
            "state": state,
            "history": row.get("history"),
            "success": success,
        }
        total_connections += 1
        successful += 1 if success else 0
        if src and dst:
            unique_connection_keys.add((
                "|".join(sorted((src, dst))),
                entry["connection_info.protocol_name"]
                or entry["service.name"]
                or f"port:{entry['dst_endpoint.port'] if entry['dst_endpoint.port'] is not None else 'unknown'}",
            ))
        stamp = _float(row.get("timestamp"))
        if stamp is not None:
            timing_min = stamp if timing_count == 0 else min(timing_min, stamp)
            timing_max = stamp if timing_count == 0 else max(timing_max, stamp)
            timing_count += 1
        if row.get("orientation_corrected"):
            corrected_connections += 1
        # Keep the rows that will be listed: those involving a host named in a finding or an OT/ICS service first,
        # then the busiest. Only about twice the limit is held at any moment.
        relevant = src in finding_devices or dst in finding_devices or service.lower() in ot_service_names
        rank = (0 if relevant else 1, -((entry["orig_bytes"] or 0) + (entry["resp_bytes"] or 0)))
        time_key = _connection_sort_key(row)
        if connection_cap and src and dst:
            edge_key = (src, dst, service)
            slot = edge_slots.get(edge_key)
            if slot is not None:
                slot[0] += 1
                if rank < slot[1]:
                    slot[1], slot[2], slot[3] = rank, time_key, entry
            elif edge_key in untracked_edges or (slot_floor is not None and rank > slot_floor):
                untracked_edges.add(edge_key)
            else:
                edge_slots[edge_key] = [1, rank, time_key, entry]
                if track_cap and len(edge_slots) >= track_cap:  # keep only the best-ranked distinct connections in memory
                    best = sorted(edge_slots.items(), key=lambda item: (item[1][1], item[1][2]))
                    untracked_edges.update(key for key, _slot in best[unique_cap:])
                    edge_slots = dict(best[:unique_cap])
                    slot_floor = best[unique_cap - 1][1][1]
        if not (connection_cap and worst_kept is not None and rank > worst_kept):
            pending.append((rank, time_key, entry))
            if connection_cap and len(pending) >= 2 * connection_cap:
                pending.sort(key=_pending_order)
                del pending[connection_cap:]
                worst_kept = pending[-1][0]
        if src and dst and not _public(src) and _public(dst):
            outbound_counts[(src, dst, dport or 0, service)] += 1
        src_asset = asset_by_ip.get(src)
        dst_asset = asset_by_ip.get(dst)
        if src and dst and (_is_ot_asset(src_asset, segment_roles) or _is_ot_asset(dst_asset, segment_roles)):
            src_seg = _text((src_asset or {}).get("segment"))
            dst_seg = _text((dst_asset or {}).get("segment"))
            if src_seg and dst_seg and src_seg != dst_seg:
                cross_counts[(src, dst, dport or 0, service)] += 1

    all_service_names = {name for name, _port in service_counts}
    # Unnamed TCP ports that only ever received unanswered attempts (a port scan, or traffic to a closed port) are
    # listed apart from the services: nothing answered there, so counting each port as a service buries the real ones.
    probed_service_names = {name for name in all_service_names if name.startswith("tcp/") and name not in answered_services}
    observed_service_names = all_service_names - probed_service_names
    unnamed_service_names = {name for name in observed_service_names if name.startswith(UNNAMED_SERVICE_PREFIXES)}
    named_service_names = observed_service_names - unnamed_service_names
    known_services: list[dict[str, Any]] = []
    unknown_services: dict[str, int] = {}
    unanswered_probe_services: dict[str, int] = {}
    for (name, port), count in sorted(service_counts.items(), key=lambda item: (-item[1], item[0][0])):
        if name in probed_service_names:
            unanswered_probe_services[name] = unanswered_probe_services.get(name, 0) + count
        elif name in unnamed_service_names:
            unknown_services[name] = unknown_services.get(name, 0) + count
        else:
            known_services.append({"name": name, "port": port or None, "count": count})

    ot_devices: list[dict[str, Any]] = []
    it_devices: list[dict[str, Any]] = []
    edge_devices: list[dict[str, Any]] = []
    host_class = {ip: ("edge" if _public(ip) else "ot" if _is_ot_asset(asset_by_ip.get(ip), segment_roles) else "it") for ip in hosts}
    class_totals = Counter(host_class.values())
    # Hosts in the Detection Context asset list are listed even with no traffic; say how many were actually seen.
    observed_hosts = {ip for ip in hosts if host_traffic.get(ip)}
    listed_hosts = sorted(hosts)
    max_devices = _limit("ELEVADR_REPORT_MAX_DEVICES", DEFAULT_MAX_DEVICES)
    if max_devices and len(listed_hosts) > max_devices:
        listed_hosts = sorted(
            sorted(
                hosts,
                key=lambda ip: (
                    0 if ip in finding_devices else 1,
                    0 if host_class[ip] == "ot" else 1,
                    0 if ip in asset_by_ip else 1,
                    -host_traffic[ip],
                    ip,
                ),
            )[:max_devices]
        )
        limits["devices"] = {"total": len(hosts), "listed": len(listed_hosts)}
    device_services_total = device_services_listed = 0
    for ip in listed_hosts:
        # Ports that only ever received unanswered attempts are probes, not services (see the service counts), so they are
        # not listed on the devices either.
        incoming, incoming_total = _top_services(host_incoming.get(ip, {}), probed_service_names)
        outgoing, outgoing_total = _top_services(host_outgoing.get(ip, {}), probed_service_names)
        device = _device(ip, asset_by_ip.get(ip), incoming, outgoing, segment_roles)
        device_services_total += incoming_total + outgoing_total
        device_services_listed += len(incoming) + len(outgoing)
        if incoming_total > len(incoming):
            device["incoming_services_total"] = incoming_total
        if outgoing_total > len(outgoing):
            device["sent_services_total"] = outgoing_total
        {"edge": edge_devices, "ot": ot_devices, "it": it_devices}[host_class[ip]].append(device)
    if device_services_total > device_services_listed:
        limits["device_services"] = {"total": device_services_total, "listed": device_services_listed}

    cross_lines = [
        {"src_endpoint.ip": src, "dst_endpoint.ip": dst, "dst_endpoint.port": port, "service.name": service, "count": count}
        for (src, dst, port, service), count in sorted(cross_counts.items())
    ]
    suspicious = [
        {"src_endpoint.ip": src, "dst_endpoint.ip": dst, "dst_endpoint.port": port, "service.name": service, "count": count}
        for (src, dst, port, service), count in sorted(outbound_counts.items())
    ]
    total_cross_paths, total_outbound_paths = len(cross_lines), len(suspicious)
    max_paths = _limit("ELEVADR_REPORT_MAX_PATHS", DEFAULT_MAX_PATHS)
    if max_paths and total_cross_paths > max_paths:
        cross_lines = _busiest(cross_lines, max_paths)
        limits["cross_segment_paths"] = {"total": total_cross_paths, "listed": len(cross_lines)}
    if max_paths and total_outbound_paths > max_paths:
        suspicious = _busiest(suspicious, max_paths)
        limits["outbound_paths"] = {"total": total_outbound_paths, "listed": len(suspicious)}

    unsuccessful = total_connections - successful
    # Counted over every connection, before the list below is limited, so it is a capture-wide total.
    # A connection here is one unique host pair and protocol (the same key the web interface uses).
    pending.sort(key=_pending_order)
    if connection_cap and total_connections > connection_cap:
        # Every distinct connection keeps its best-ranked record (up to the unique limit), then the remaining room goes to the
        # most relevant and busiest records. Records that share a connection carry how many there were in all.
        reps = sorted(edge_slots.values(), key=lambda slot: (slot[1], slot[2]))
        if unique_cap:
            del reps[unique_cap:]
        rep_ids = {id(slot[3]) for slot in reps}
        fill = [item for item in pending if id(item[2]) not in rep_ids][: max(connection_cap - len(reps), 0)]
        pending = [(slot[1], slot[2], slot[3]) for slot in reps] + fill
        listed_edges: set[tuple[str, str, str]] = set()
        for _rank, _key, entry in pending:
            src_ip, dst_ip = entry["src_endpoint.ip"], entry["dst_endpoint.ip"]
            if src_ip and dst_ip:
                edge_key = (src_ip, dst_ip, entry["service.name"])
                listed_edges.add(edge_key)
                if edge_key in edge_slots and edge_key not in untracked_edges:
                    entry["record_count"] = edge_slots[edge_key][0]
        limits["connections"] = {"total": total_connections, "listed": len(pending)}
        distinct_edges = len(set(edge_slots) | untracked_edges)
        if distinct_edges > len(listed_edges):
            limits["connection_paths"] = {"total": distinct_edges, "listed": len(listed_edges)}
    report_connections = [entry for _rank, _key, entry in sorted(pending, key=lambda item: item[1])]
    pending = []
    edge_slots = {}
    report_id = f"elevadr-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid4().hex[:8]}"

    report = {
        "report_version": "2.0.0",
        "report_id": report_id,
        "executive_summary": {
            "analysis_summary": f"Analyzed {source_filename} with {len(module_results)} detector modules and produced {len(module_findings)} detector finding(s).",
            "device_summary": f"Observed {len(hosts)} host(s), including {class_totals['ot']} OT-classified host(s).",
            "service_summary": f"Observed {len(observed_service_names)} distinct service name(s) across {total_connections} connection record(s)."
            + (f" A further {len(probed_service_names)} TCP port(s) only received unanswered attempts." if probed_service_names else ""),
        },
        "modules": {
            "service_panel": {
                "num_known_services": len(named_service_names),
                "num_ot_services": len(observed_service_names & ot_service_names),
                "num_risky_services": len(risky_service_names),
                "num_unknown_services": len(unnamed_service_names),
            },
            "device_panel": {
                "hosts": len(hosts),
                "observed_hosts": len(observed_hosts),
                "inventory_only_hosts": len(hosts) - len(observed_hosts),
                "ot_hosts": class_totals["ot"],
                "it_hosts": class_totals["it"],
                "edge_hosts": class_totals["edge"],
                "ot_cross_segment": total_cross_paths,
            },
            "service_risk_breakdown_panel": {
                "risk_category_counts": {key: len(risk_services[key]) for key in sorted(risk_services)},
                "risk_category_services": {key: sorted(risk_services[key]) for key in sorted(risk_services)},
            },
            "service_count_panel": {
                "service_count": len(observed_service_names),
                "service_connections_count": {
                    "known_services": known_services,
                    "unknown_services": unknown_services,
                    **({"unanswered_probe_services": unanswered_probe_services} if unanswered_probe_services else {}),
                },
            },
            "connection_success_panel": {
                "summary": {
                    "successful_count": successful,
                    "unsuccessful_count": unsuccessful,
                    "unique_connection_count": len(unique_connection_keys),
                    "by_state": {key: state_counts[key] for key in sorted(state_counts)},
                },
                "connections": report_connections,
            },
            "suspicious_outbound_connections_panel": suspicious,
            "ot_cross_segment_lines_panel": {
                "lines": cross_lines,
                "subnet_pair_counts": [],
                "dst_subnet_counts": [],
                "ot_device_counts": [],
            },
            "ot_devices": ot_devices,
            "it_devices": it_devices,
            "edge_devices": edge_devices,
            "ot_services": [
                {
                    "service.name": service,
                    "service.description": "Observed OT/ICS service",
                    "service.information_categories": "control",
                    "service.risk_categories": "detector_observed" if service in risky_service_names else "",
                }
                for service in sorted(observed_service_names & ot_service_names)
            ],
        },
        "arch_insights": {
            "detector_results": module_results,
            "detector_findings": module_findings,
            "detector_errors": module_errors,
            "analysis_provenance": {
                "source_type": "pcap",
                "source_filename": source_filename,
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "detection_context_profile_id": profile.get("id", ""),
                "detection_context_profile_name": profile.get("name", ""),
                "detection_context_schema_version": profile.get("schemaVersion"),
                "modules_requested": list(profile.get("selectedModules", [])) if isinstance(profile.get("selectedModules"), list) else [],
                "detector_modules_requested": detector_modules_requested if detector_modules_requested is not None else len(module_results),
                "detector_modules_completed": len(module_results),
                "detector_modules_failed": len(module_errors or []),
                "zeek_runtime": zeek_runtime or "unknown",
                "zeek_log_types": {key: (zeek_log_types or {})[key] for key in sorted(zeek_log_types or {})},
            },
            "detection_context_snapshot": _stable_json_value(profile),
        },
    }
    if limits:
        # Say plainly that some lists are partial; totals, counts and detector results cover the whole capture.
        report["arch_insights"]["analysis_provenance"]["report_limits"] = limits
    # Stripped or anonymized captures can give every packet the same timestamp. Durations, rates and "within N
    # seconds" findings are then meaningless, so say so rather than let them read as real timing.
    if timing_count >= 10 and timing_max == timing_min:
        report["arch_insights"]["analysis_provenance"]["capture_has_no_timing"] = True
        for finding in module_findings:
            if finding.get("module_id") in TIME_DEPENDENT_MODULES:
                finding["timing_unreliable"] = True
    # Connections the capture picked up mid-stream were recorded backwards by Zeek and turned around by the parser.
    if corrected_connections:
        report["arch_insights"]["analysis_provenance"]["orientation_corrected_connections"] = corrected_connections
    return report
