"""Shared helper: combine several findings that describe one event into a single finding."""

from __future__ import annotations

from typing import Any

from elevadr_modules.models import Finding

MAX_MERGED_ITEMS = 500
MAX_MERGED_EVIDENCE = 25
_SEVERITY = ["informational", "low", "medium", "high", "critical"]
_CONFIDENCE = ["low", "medium", "high"]


def merge_findings(members: list[Finding], *, title: str, summary: str, extra_tags: list[str], metadata: dict[str, Any]) -> Finding:
    """One finding for ``members``: the union of their devices, services, ports and pairs; the highest severity; the lowest confidence."""
    def union(attribute: str) -> list[Any]:
        seen: list[Any] = []
        for member in members:
            for item in getattr(member, attribute):
                if item not in seen:
                    seen.append(item)
        return seen[:MAX_MERGED_ITEMS]

    per_member = max(1, MAX_MERGED_EVIDENCE // len(members))
    tags = list(dict.fromkeys([tag for member in members for tag in member.tags] + extra_tags))
    return Finding(
        title=title,
        severity=max((m.severity for m in members), key=_SEVERITY.index),
        summary=summary,
        confidence=min((m.confidence for m in members), key=_CONFIDENCE.index),
        detection_basis=members[0].detection_basis,
        devices=union("devices"),
        services=union("services"),
        ports=sorted(set(union("ports"))),
        connection_pairs=union("connection_pairs"),
        flows=[flow for m in members for flow in m.flows[:per_member]][:MAX_MERGED_EVIDENCE],
        subnets=union("subnets"),
        timestamps=sorted((t for m in members for t in m.timestamps[:per_member]), key=str)[:MAX_MERGED_EVIDENCE],
        tags=tags,
        metadata={**metadata, "grouped_findings": len(members)},
    )


UNANSWERED_TCP_STATES = {"S0", "REJ", "RSTOS0", "SH"}


def is_unanswered_tcp(row: dict[str, Any]) -> bool:
    """A TCP attempt that got no answer or was rejected: a probe of a port, not evidence of a protocol or service."""
    protocol = str(row.get("protocol", row.get("proto")) or "").lower()
    state = str(row.get("connection_state", row.get("conn_state", row.get("zeek_state"))) or "").upper()
    return protocol in ("tcp", "") and state in UNANSWERED_TCP_STATES


def group_by(findings: list[Finding], key, minimum: int):
    """Split ``findings`` into (kept individually, {key: members}) where a key has at least ``minimum`` members. ``key`` may return None to opt out."""
    buckets: dict[Any, list[Finding]] = {}
    for finding in findings:
        value = key(finding)
        if value is not None:
            buckets.setdefault(value, []).append(finding)
    grouped = {k: v for k, v in buckets.items() if len(v) >= minimum}
    taken = {id(f) for members in grouped.values() for f in members}
    return [f for f in findings if id(f) not in taken], grouped
