"""Cross-module finding correlation.

Several detector modules observe the same underlying behavior (for example, an
unapproved DHCP server is seen by both ``rogue_dhcp_static_ot`` and
``unexpected_dhcp_server``). This post-processing step runs after every selected
module has completed and:

1. removes the one finding that is a strict duplicate of another module's finding
   (the rogue-DHCP "server activity" finding when ``unexpected_dhcp_server`` reported
   the same server), carrying its extra evidence into the surviving finding, and
2. tags findings that describe the same underlying event with a shared
   ``event_group_key`` (plus ``event_group_modules`` and ``event_group_size``) in
   ``finding.metadata``, so reports can count and display related findings once.

It only adds metadata keys and never invents findings. Detector modules stay
unaware of each other.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping, MutableMapping
from typing import Any

__all__ = ["correlate_serialized_results", "EVENT_GROUPS"]

DHCP_ROGUE_MODULE = "rogue_dhcp_static_ot"
DHCP_UNEXPECTED_MODULE = "unexpected_dhcp_server"


def _pair(a: Any, b: Any) -> str:
    return "|".join(sorted((str(a), str(b))))


def _pairs_from_connection_pairs(finding: Mapping[str, Any]) -> set[str]:
    return {
        _pair(p.get("source"), p.get("destination"))
        for p in finding.get("connection_pairs", []) or []
        if isinstance(p, Mapping) and p.get("source") and p.get("destination")
    }


def _zone_events(finding: Mapping[str, Any]) -> set[str]:
    # 08 emits one finding per host pair (devices[0:2]); 10 aggregates many pairs (connection_pairs).
    pairs = _pairs_from_connection_pairs(finding)
    devices = [str(d) for d in finding.get("devices", []) or []]
    if not pairs and len(devices) >= 2:
        pairs = {_pair(devices[0], devices[1])}
    return pairs


def _client_server_events(finding: Mapping[str, Any]) -> set[str]:
    # First device is the client; the remaining devices are the resolvers / time servers it used.
    devices = [str(d) for d in finding.get("devices", []) or []]
    return {f"{devices[0]}->{peer}" for peer in devices[1:]} if len(devices) >= 2 else set()


def _peer_pair_events(finding: Mapping[str, Any]) -> set[str]:
    devices = [str(d) for d in finding.get("devices", []) or []]
    metadata = finding.get("metadata", {}) or {}
    hosts = metadata.get("ot_hosts") or devices[:2]
    return {_pair(hosts[0], hosts[1])} if len(hosts) >= 2 else set()


def _dhcp_server_events(finding: Mapping[str, Any]) -> set[str]:
    metadata = finding.get("metadata", {}) or {}
    server = metadata.get("server_ip")
    if not server:
        pairs = finding.get("connection_pairs", []) or []
        server = pairs[0].get("source") if pairs and isinstance(pairs[0], Mapping) else None
    if not server:
        devices = finding.get("devices", []) or []
        server = devices[0] if devices else None
    return {str(server)} if server else set()


# group name -> (module id -> function returning the set of underlying-event ids a finding covers)
EVENT_GROUPS: dict[str, dict[str, Callable[[Mapping[str, Any]], set[str]]]] = {
    "zone-crossing": {
        "control_system_enterprise_non_dmz": _zone_events,
        "cross_purdue_level_traffic": _zone_events,
    },
    "dns-resolver": {
        "dns_source_drift": _client_server_events,
        "ot_external_dns_resolver": _client_server_events,
    },
    "ntp-server": {
        "ntp_internet_multi_dest_ot": _client_server_events,
        "ntp_source_drift": _client_server_events,
    },
    "ot-timing": {
        "controller_communication_jitter": _peer_pair_events,
        "polling_cadence_disruption": _peer_pair_events,
        "ot_asset_gone_silent": _peer_pair_events,
    },
    "dhcp-server": {
        DHCP_ROGUE_MODULE: _dhcp_server_events,
        DHCP_UNEXPECTED_MODULE: _dhcp_server_events,
    },
}


def correlate_serialized_results(module_results: Iterable[MutableMapping[str, Any]]) -> dict[str, int]:
    """Mutate serialized module results in place. Returns counters for the caller/tests."""
    results = [r for r in module_results if isinstance(r, MutableMapping)]
    by_module = {str(r.get("module_id")): r for r in results}
    suppressed = _merge_dhcp_duplicates(by_module)
    groups = _tag_event_groups(by_module)
    return {"duplicate_findings_merged": suppressed, "event_groups": groups}


# ---------------------------------------------------------------------------------------------
# 1. strict duplicate: rogue_dhcp_static_ot "unexpected server" finding vs unexpected_dhcp_server
# ---------------------------------------------------------------------------------------------
def _merge_dhcp_duplicates(by_module: Mapping[str, MutableMapping[str, Any]]) -> int:
    rogue, unexpected = by_module.get(DHCP_ROGUE_MODULE), by_module.get(DHCP_UNEXPECTED_MODULE)
    if not rogue or not unexpected:
        return 0
    survivors: dict[str, MutableMapping[str, Any]] = {}
    for finding in unexpected.get("findings", []) or []:
        for server in _dhcp_server_events(finding):
            survivors[server] = finding
    if not survivors:
        return 0
    kept: list[Any] = []
    merged = 0
    for finding in rogue.get("findings", []) or []:
        metadata = finding.get("metadata", {}) or {}
        target = survivors.get(str(metadata.get("server_ip"))) if metadata.get("finding_type") == "unexpected_dhcp_server" else None
        if target is None:
            kept.append(finding)
            continue
        merged += 1
        target_meta = target.setdefault("metadata", {})
        target_meta.setdefault("also_reported_by", []).append({
            "module_id": DHCP_ROGUE_MODULE,
            "title": finding.get("title"),
            "finding_type": metadata.get("finding_type"),
            "event_count": metadata.get("event_count"),
            "message_types": metadata.get("message_types"),
        })
        devices = target.setdefault("devices", [])
        for device in finding.get("devices", []) or []:   # carry affected clients (MAC/IP) over
            if device not in devices:
                devices.append(device)
        for pair in finding.get("connection_pairs", []) or []:
            if pair not in target.setdefault("connection_pairs", []):
                target["connection_pairs"].append(pair)
    if merged:
        rogue["findings"] = kept
        metrics = rogue.setdefault("metrics", {})
        if "dhcp_findings" in metrics:
            metrics["dhcp_findings"] = len(kept)
        metrics["findings_merged_into_unexpected_dhcp_server"] = merged
        notes = rogue.setdefault("evidence", {}).setdefault("notes", [])
        notes.append(
            "The 'DHCP server activity from unexpected host' finding is not repeated here when unexpected_dhcp_server "
            "reported the same server; it is merged into that finding (see its also_reported_by metadata)."
        )
    return merged


# ---------------------------------------------------------------------------------------------
# 2. shared underlying-event key
# ---------------------------------------------------------------------------------------------
def _tag_event_groups(by_module: Mapping[str, MutableMapping[str, Any]]) -> int:
    total_groups = 0
    for group, extractors in EVENT_GROUPS.items():
        members: list[tuple[str, MutableMapping[str, Any], set[str]]] = []
        for module_id, extractor in extractors.items():
            result = by_module.get(module_id)
            for finding in (result or {}).get("findings", []) or []:
                events = extractor(finding)
                if events:
                    members.append((module_id, finding, events))
        if not members:
            continue
        parent = list(range(len(members)))

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        owner: dict[str, int] = {}
        for index, (_m, _f, events) in enumerate(members):
            for event in events:
                if event in owner:
                    parent[find(index)] = find(owner[event])
                else:
                    owner[event] = index
        components: dict[int, list[int]] = {}
        for index in range(len(members)):
            components.setdefault(find(index), []).append(index)
        for indices in components.values():
            events = sorted({e for i in indices for e in members[i][2]})
            modules = sorted({members[i][0] for i in indices})
            key = f"{group}-{hashlib.sha1('|'.join(events).encode('utf-8')).hexdigest()[:10]}"
            for i in indices:
                meta = members[i][1].setdefault("metadata", {})
                meta["event_group_key"] = key
                meta["event_group_size"] = len(indices)
                meta["event_group_modules"] = modules
            total_groups += 1
    return total_groups
