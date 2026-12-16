from __future__ import annotations

import bisect
from collections import defaultdict
from dataclasses import dataclass, field
import ipaddress
from typing import Any

from elevadr_modules.models import AnalysisContext, Finding, ModuleResult
from elevadr_modules.modules.base import AnalysisModule, ModuleMetadata
from elevadr_modules.modules._grouping import group_by, merge_findings
from elevadr_modules.modules._segment_index import most_specific_segment


DEFAULT_BASELINE_SECONDS = 300.0
DEFAULT_MIN_POST_BASELINE_OCCURRENCES = 1
MAX_EVIDENCE_FLOWS = 10
# A host that shows many new services is reported once with a summary after this many individual findings. Without a cap a
# scan, or a honeypot, makes one finding per port: a one-hour capture produced 235,000 of them.
MAX_NEW_SERVICE_FINDINGS_PER_HOST = 50
MAX_BASELINE_SERVICES_LISTED = 100
# A TCP attempt in one of these Zeek states was never answered: the host did not offer anything, so no service appeared.
UNANSWERED_TCP_STATES = frozenset({"S0", "REJ", "RSTOS0", "SH"})
OT_ROLE_TOKENS = {"ot", "control", "ics", "scada", "operations", "industrial", "process"}


@dataclass(slots=True)
class _Segment:
    cidr: str
    name: str
    role: str
    network: ipaddress._BaseNetwork


@dataclass(slots=True)
class _Observation:
    row: dict[str, Any]
    timestamp: float
    host: str
    peer: str
    protocol: str
    port: int | None
    service: str
    identity: str
    segment: _Segment
    detection_basis: str


@dataclass(slots=True)
class _Group:
    """What the findings need from every connection to one service on one OT host, kept without keeping every row."""

    count: int = 0
    first: _Observation | None = None
    evidence: list[tuple[float, int, _Observation]] = field(default_factory=list)  # the earliest few, in time order
    peers: set[str] = field(default_factory=set)
    # The service identity fixes the service name and the port, so there is one of each per group: they are read from
    # ``first`` instead of being collected in sets.

    def add(self, item: _Observation, sequence: int) -> None:
        self.count += 1
        key = (item.timestamp, sequence)
        if self.first is None or key < (self.first.timestamp, self._first_sequence):
            self.first = item
            self._first_sequence = sequence
        self.peers.add(item.peer)
        entry = (item.timestamp, sequence, item)
        if len(self.evidence) < MAX_EVIDENCE_FLOWS or entry[:2] < self.evidence[-1][:2]:
            bisect.insort(self.evidence, entry, key=lambda value: value[:2])
            del self.evidence[MAX_EVIDENCE_FLOWS:]

    _first_sequence: int = 0


class NewServiceEmergenceOtModule(AnalysisModule):
    metadata = ModuleMetadata(
        id="new_service_emergence_ot",
        name="New Service Emergence in OT (Baseline Drift)",
        description=(
            "Identifies services newly observed on configured OT hosts after an established baseline period, "
            "using Zeek service identification when available and protocol/port identity as a fallback."
        ),
        category="security_analysis",
        required_logs=("conn",),
        default_enabled=True,
    )

    def analyze(self, context: AnalysisContext) -> ModuleResult:
        segments = _load_segments(context.metadata)
        policy = _policy(context.metadata)
        ot_segments = [segment for segment in segments if _is_ot_role(segment.role)]

        if not context.connections:
            return _empty_result(self.metadata.id, segments, policy, note="conn.log is required for baseline service-drift analysis.")
        if not ot_segments:
            return _empty_result(
                self.metadata.id,
                segments,
                policy,
                note="No configured OT/control segments were found; OT membership is not inferred from private addressing.",
            )

        capture_start: float | None = None
        capture_end: float | None = None
        for row in context.connections:
            timestamp = _as_float(row.get("timestamp", row.get("ts")))
            if timestamp is None:
                continue
            capture_start = timestamp if capture_start is None else min(capture_start, timestamp)
            capture_end = timestamp if capture_end is None else max(capture_end, timestamp)

        skipped_unclassified = 0
        skipped_missing_timestamp = 0
        skipped_allowlisted = 0
        skipped_unanswered = 0
        # Anchor the baseline to the packet-capture timeline, not to the first qualifying OT service observation.
        # Otherwise a service that first appears late in the capture can incorrectly start its own fresh baseline and
        # suppress the very drift this detector is meant to find.
        baseline_end = (capture_start if capture_start is not None else 0.0) + policy["baseline_seconds"]
        baseline_by_host: dict[str, set[str]] = defaultdict(set)
        post_by_host_service: dict[tuple[str, str], _Group] = defaultdict(_Group)
        hosts_observed: set[str] = set()
        observed = 0

        for row in context.connections:
            host = _text(row.get("destination_ip", row.get("id.resp_h")))
            peer = _text(row.get("source_ip", row.get("id.orig_h")))
            if not host or not peer:
                skipped_unclassified += 1
                continue
            segment = _segment_for_ip(host, ot_segments)
            if segment is None:
                continue
            timestamp = _as_float(row.get("timestamp", row.get("ts")))
            if timestamp is None:
                skipped_missing_timestamp += 1
                continue
            protocol = _text(row.get("protocol", row.get("proto"))).lower() or "unknown"
            if policy["ignore_unanswered_attempts"] and protocol == "tcp" and _text(row.get("zeek_state", row.get("conn_state"))).upper() in UNANSWERED_TCP_STATES:
                skipped_unanswered += 1
                continue
            port = _as_int(row.get("destination_port", row.get("id.resp_p")))
            service = _normalize_service(row.get("service"))
            detection_basis = "zeek_service" if service != "unknown" else "port"
            identity = _service_identity(service, protocol, port)
            if _allowlisted(host, identity, policy):
                skipped_allowlisted += 1
                continue
            observed += 1
            hosts_observed.add(host)
            if timestamp <= baseline_end:
                baseline_by_host[host].add(identity)
                continue
            item = _Observation(
                row=row, timestamp=timestamp, host=host, peer=peer, protocol=protocol, port=port, service=service,
                identity=identity, segment=segment, detection_basis=detection_basis,
            )
            post_by_host_service[(host, identity)].add(item, observed)

        if not observed:
            return ModuleResult(
                module_id=self.metadata.id,
                findings=[],
                metrics={"service_drift_findings": 0, "ot_hosts_observed": 0, "baseline_services": 0, "new_services": 0},
                evidence={
                    "inspected_logs": ["conn"],
                    "segments_loaded": len(segments),
                    "ot_segments_loaded": len(ot_segments),
                    "thresholds": policy,
                    "skipped_unclassified": skipped_unclassified,
                    "skipped_missing_timestamp": skipped_missing_timestamp,
                    "skipped_allowlisted": skipped_allowlisted,
                    "skipped_unanswered_attempts": skipped_unanswered,
                },
                warnings=[],
            )

        findings: list[Finding] = []
        new_services = 0
        listed_per_host: dict[str, int] = defaultdict(int)
        overflow_per_host: dict[str, list[tuple[str, _Group]]] = defaultdict(list)
        for (host, identity), group in sorted(post_by_host_service.items()):
            if identity in baseline_by_host.get(host, set()):
                continue
            if group.count < policy["min_post_baseline_occurrences"]:
                continue
            new_services += 1
            if listed_per_host[host] >= MAX_NEW_SERVICE_FINDINGS_PER_HOST:
                overflow_per_host[host].append((identity, group))
                continue
            listed_per_host[host] += 1
            findings.append(_finding(host, identity, group, baseline_by_host.get(host, set()), baseline_end, policy))
        for host, extra in sorted(overflow_per_host.items()):
            findings.append(_overflow_finding(host, extra, listed_per_host[host], baseline_by_host.get(host, set()), baseline_end))

        ungrouped = len(findings)
        findings, groups = group_by(findings, lambda f: f.metadata.get("service_identity"), GROUP_MIN_HOSTS)
        for identity, members in groups.items():
            hosts = sorted({str(m.metadata["ot_host"]) for m in members})
            occurrences = sum(int(m.metadata.get("post_baseline_occurrences", 0)) for m in members)
            findings.append(merge_findings(
                members,
                title=f"New service observed on {len(hosts)} OT hosts: {identity}",
                summary=(f"Service identity {identity} began appearing on {len(hosts)} OT hosts after the baseline period "
                         f"({', '.join(hosts[:6])}{', ...' if len(hosts) > 6 else ''}); it was not in their established baselines ({occurrences} observations)."),
                extra_tags=["fan-out"],
                metadata={"service_identity": identity, "ot_hosts": hosts[:500], "post_baseline_occurrences": occurrences,
                          "first_seen_timestamp": min(float(m.metadata.get("first_seen_timestamp", 0)) for m in members), "baseline_end_timestamp": baseline_end},
            ))
        # policy.group_services_per_host=false keeps every new service as its own finding.
        per_host_minimum = GROUP_MIN_SERVICES_PER_HOST if policy["group_services_per_host"] else 10**9
        findings, host_groups = group_by(findings, lambda f: f.metadata.get("ot_host") if "service_identity" in f.metadata and "ot_hosts" not in f.metadata else None, per_host_minimum)
        for host, members in host_groups.items():
            identities = sorted({str(m.metadata["service_identity"]) for m in members})
            occurrences = sum(int(m.metadata.get("post_baseline_occurrences", 0)) for m in members)
            findings.append(merge_findings(
                members,
                title=f"{len(identities)} new services observed on OT host: {host}",
                summary=(f"OT host {host} began exhibiting {len(identities)} service identities that were not in its baseline "
                         f"({', '.join(identities[:8])}{', ...' if len(identities) > 8 else ''}; {occurrences} observations). "
                         "A host that suddenly offers or receives traffic on many new services may be being scanned, may have changed role, or may have had a service enabled that should not be."),
                extra_tags=["summary"],
                metadata={"ot_host": host, "service_identities": identities[:500], "new_services_total": len(identities), "post_baseline_occurrences": occurrences,
                          "first_seen_timestamp": min(float(m.metadata.get("first_seen_timestamp", 0)) for m in members), "baseline_end_timestamp": baseline_end},
            ))
        return ModuleResult(
            module_id=self.metadata.id,
            findings=findings,
            metrics={
                "service_drift_findings": len(findings),
                "ungrouped_findings": ungrouped,
                "ot_hosts_observed": len(hosts_observed),
                "baseline_services": sum(len(values) for values in baseline_by_host.values()),
                "new_services": new_services,
                "post_baseline_service_groups": len(post_by_host_service),
            },
            evidence={
                "inspected_logs": ["conn"],
                "segments_loaded": len(segments),
                "ot_segments_loaded": len(ot_segments),
                "capture_start": capture_start,
                "capture_end": capture_end,
                "baseline_start": capture_start,
                "baseline_end": baseline_end,
                "thresholds": policy,
                "skipped_unclassified": skipped_unclassified,
                "skipped_missing_timestamp": skipped_missing_timestamp,
                "skipped_allowlisted": skipped_allowlisted,
                "skipped_unanswered_attempts": skipped_unanswered,
                "notes": [
                    "A TCP attempt that was never answered (a SYN with no reply, or a reject) is not counted as a service: the host did not offer anything. Set ignore_unanswered_attempts to false in service_baseline_policy to count them.",
                    f"At most {MAX_NEW_SERVICE_FINDINGS_PER_HOST} new services are reported individually per host; any more are summarized in one finding for that host.",
                    "The baseline window is anchored to the start of the packet capture, not to the first qualifying OT service observation.",
                    "A service is considered new only when it is first observed on the responding OT host after the configured baseline window.",
                    "Zeek service identification is preferred; protocol/destination-port identity is used only when Zeek has no application service label.",
                    "This detector requires configured OT segments and does not infer OT membership from RFC1918/private addressing.",
                    "Planned maintenance, firmware updates, temporary engineering access, or sensor placement changes can legitimately introduce new services and should be correlated with change records.",
                ],
            },
            warnings=[],
        )


GROUP_MIN_HOSTS = 5
GROUP_MIN_SERVICES_PER_HOST = 4


def _finding(host: str, identity: str, group: _Group, baseline: set[str], baseline_end: float, policy: dict[str, Any]) -> Finding:
    first = group.first
    assert first is not None
    evidence = [entry[2] for entry in group.evidence]
    count = group.count
    confidence = "high" if first.detection_basis == "zeek_service" and count >= 2 else "medium"
    severity = "medium"
    peers = sorted(group.peers)
    services = [first.service] if first.service != "unknown" else []
    ports = [first.port] if first.port is not None else []
    return Finding(
        title=f"New service observed on OT host: {host} ({identity})",
        severity=severity,
        confidence=confidence,
        detection_basis=first.detection_basis,
        summary=(
            f"OT host {host} in segment {first.segment.name} began exhibiting service identity {identity} after the baseline period. "
            f"The service was not present in that host's established baseline and was observed {count} time(s) after baseline end."
        ),
        devices=[host] + peers[:25],
        services=services,
        ports=ports,
        connection_pairs=[{"source": peer, "destination": host, "port": first.port, "protocol": first.protocol} for peer in peers[:25]],
        flows=[item.row for item in evidence],
        subnets=[first.segment.cidr],
        timestamps=[item.timestamp for item in evidence],
        tags=["ot", "baseline-drift", "new-service", "service-emergence"],
        metadata={
            "ot_host": host,
            "ot_segment": first.segment.name,
            "service_identity": identity,
            "first_seen_timestamp": first.timestamp,
            "baseline_end_timestamp": baseline_end,
            "post_baseline_occurrences": count,
            "baseline_service_count": len(baseline),
            "baseline_services": sorted(baseline)[:MAX_BASELINE_SERVICES_LISTED],
            "baseline_services_truncated": len(baseline) > MAX_BASELINE_SERVICES_LISTED,
            "peer_sample": peers[:50],
            "evidence_truncated": count > len(evidence),
            "min_post_baseline_occurrences": policy["min_post_baseline_occurrences"],
        },
    )


def _overflow_finding(host: str, extra: list[tuple[str, _Group]], listed: int, baseline: set[str], baseline_end: float) -> Finding:
    """One finding for the new services on a host beyond the ones reported individually."""
    groups = [group for _identity, group in extra]
    firsts = [group.first for group in groups if group.first is not None]
    earliest = min(firsts, key=lambda item: item.timestamp)
    peers = sorted({peer for group in groups for peer in group.peers})
    ports = sorted({group.first.port for group in groups if group.first is not None and group.first.port is not None})
    identities = [identity for identity, _group in extra]
    evidence = sorted((entry for group in groups for entry in group.evidence), key=lambda entry: entry[:2])[:MAX_EVIDENCE_FLOWS]
    total = listed + len(extra)
    return Finding(
        title=f"{len(extra)} more new services observed on OT host: {host}",
        severity="medium",
        confidence="medium",
        detection_basis="port",
        summary=(
            f"OT host {host} in segment {earliest.segment.name} showed {total} service identities that were not in its baseline; the first "
            f"{listed} are reported individually and these {len(extra)} further ones are summarized here. A host that suddenly offers or receives "
            "traffic on many new services may be being scanned, may have changed role, or may have had a service enabled that should not be."
        ),
        devices=[host] + peers[:25],
        services=[],
        ports=ports[:200],
        connection_pairs=[{"source": peer, "destination": host, "port": None, "protocol": earliest.protocol} for peer in peers[:25]],
        flows=[entry[2].row for entry in evidence],
        subnets=[earliest.segment.cidr],
        timestamps=[entry[2].timestamp for entry in evidence],
        tags=["ot", "baseline-drift", "new-service", "service-emergence", "summary"],
        metadata={
            "ot_host": host,
            "ot_segment": earliest.segment.name,
            "new_services_total": total,
            "new_services_reported_individually": listed,
            "new_services_in_this_summary": len(extra),
            "service_identity_sample": identities[:50],
            "ports_total": len(ports),
            "first_seen_timestamp": earliest.timestamp,
            "baseline_end_timestamp": baseline_end,
            "baseline_service_count": len(baseline),
            "baseline_services": sorted(baseline)[:MAX_BASELINE_SERVICES_LISTED],
            "baseline_services_truncated": len(baseline) > MAX_BASELINE_SERVICES_LISTED,
            "peer_sample": peers[:50],
        },
    )


def _empty_result(module_id: str, segments: list[_Segment], policy: dict[str, Any], *, note: str) -> ModuleResult:
    return ModuleResult(
        module_id=module_id,
        findings=[],
        metrics={"service_drift_findings": 0, "ot_hosts_observed": 0, "baseline_services": 0, "new_services": 0},
        evidence={
            "inspected_logs": ["conn"] if segments else [],
            "segments_loaded": len(segments),
            "thresholds": policy,
            "notes": [note],
        },
        warnings=[],
    )


def _load_segments(metadata: dict[str, Any]) -> list[_Segment]:
    raw = metadata.get("segments")
    if not isinstance(raw, list):
        return []
    result: list[_Segment] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cidr = _text(item.get("cidr") or item.get("subnet"))
        if not cidr:
            continue
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        result.append(_Segment(cidr=cidr, name=_text(item.get("name")) or cidr, role=_text(item.get("role")), network=network))
    return result


def _segment_for_ip(value: str, segments: list[_Segment]) -> _Segment | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return most_specific_segment(segments, address)


def _is_ot_role(role: str) -> bool:
    value = role.strip().lower()
    return any(token in value for token in OT_ROLE_TOKENS)


def _normalize_service(value: Any) -> str:
    text = _text(value).lower()
    if not text or text in {"-", "unknown"}:
        return "unknown"
    return text


def _service_identity(service: str, protocol: str, port: int | None) -> str:
    if service != "unknown":
        suffix = f"/{protocol}:{port}" if port is not None else f"/{protocol}"
        return f"{service}{suffix}"
    return f"{protocol}:{port}" if port is not None else protocol


def _allowlisted(host: str, identity: str, policy: dict[str, Any]) -> bool:
    if host in policy["ignored_hosts"]:
        return True
    return identity in policy["ignored_services"]


def _policy(metadata: dict[str, Any]) -> dict[str, Any]:
    raw = metadata.get("service_baseline_policy")
    raw = raw if isinstance(raw, dict) else {}
    return {
        "baseline_seconds": _positive_float(raw.get("baseline_seconds"), DEFAULT_BASELINE_SECONDS),
        "min_post_baseline_occurrences": _positive_int(raw.get("min_post_baseline_occurrences"), DEFAULT_MIN_POST_BASELINE_OCCURRENCES),
        "ignored_hosts": sorted({_text(v) for v in raw.get("ignored_hosts", []) if _text(v)}),
        "ignored_services": sorted({_text(v).lower() for v in raw.get("ignored_services", []) if _text(v)}),
        "ignore_unanswered_attempts": raw.get("ignore_unanswered_attempts") is not False,
        "group_services_per_host": raw.get("group_services_per_host") is not False,
    }


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _as_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _positive_float(value: Any, default: float) -> float:
    parsed = _as_float(value)
    return parsed if parsed is not None and parsed > 0 else default


def _positive_int(value: Any, default: int) -> int:
    parsed = _as_int(value)
    return parsed if parsed is not None and parsed > 0 else default
