"""Per-module evidence coverage (first version).

Detector modules return only findings, so a module that found nothing could mean
"looked and saw nothing" or "saw no relevant traffic". The second is normal when the user selected a module
for a protocol their network does not use, so this is informational, not a defect. This step adds a
``coverage`` block to every module result and a ``coverage_summary`` to the report so the user can tell the two
apart and check them against what they expect on their network.

Statuses (per module):
  findings            the module ran and produced at least one finding
  no_findings         its required logs were present and it produced no findings
  insufficient_inputs a required log (or every log of a required one-of set) had no rows in this capture
                      (expected for protocols the network does not use)

A module that declares no required logs is reported with ``inputs_declared: false``; its
``no_findings`` is weaker because no input can be checked (listed in ``modules_without_declared_inputs``).

Report-level only: modules that were ``not_selected`` or are ``disabled_by_default``.

Deliberately NOT assessed yet (listed in the summary as ``not_assessed``): whether the traffic a
check applies to was present in a log that exists, field-level availability inside a present log, and
Detection Context / policy dependencies. A "no_findings" result is therefore "inputs present", not a
proof that the behavior was absent.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, MutableMapping
from typing import Any

__all__ = ["attach_coverage", "build_coverage_summary", "NOT_ASSESSED"]

NOT_ASSESSED = [
    "no_applicable_traffic: a log can be present while holding none of the traffic a check applies to",
    "field_level_availability: required fields inside a present log",
    "policy_context_dependencies: Detection Context assets, segments, or trusted infrastructure",
]


def _rows(context: Any, name: str) -> int:
    try:
        return len(context.log(name) or [])
    except Exception:  # unknown log name for this context version
        return 0


def attach_coverage(module: Any, context: Any, serialized: MutableMapping[str, Any]) -> None:
    """Add ``serialized['coverage']`` for one completed module. Best-effort: never raises."""
    metadata = getattr(module, "metadata", None)
    if metadata is None:
        return
    required = list(getattr(metadata, "required_logs", ()))
    required_any = list(getattr(metadata, "required_any_logs", ()))
    present = {name: _rows(context, name) for name in [*required, *required_any]}
    missing = [name for name in required if present[name] == 0]
    any_missing = bool(required_any) and not any(present[name] for name in required_any)
    findings = serialized.get("findings") or []
    if findings:
        status = "findings"
    elif missing or any_missing:
        status = "insufficient_inputs"
    else:
        status = "no_findings"
    warnings = [str(w) for w in (serialized.get("warnings") or []) if str(w).strip()]
    serialized["coverage"] = {
        "status": status,
        "findings": len(findings),
        # False when the module declares no required logs, so "no_findings" cannot be tied to any input.
        "inputs_declared": bool(required or required_any),
        "inputs_required": required,
        "inputs_required_any_of": required_any,
        "input_rows": present,
        "inputs_missing": missing,
        "required_any_of_missing": any_missing,
        "module_warnings": warnings,
    }


def build_coverage_summary(
    *,
    registry: Mapping[str, Any],
    requested_ids: Iterable[str],
    module_results: Iterable[Mapping[str, Any]],
    module_errors: Iterable[Mapping[str, Any]],
    context: Any,
) -> dict[str, Any]:
    requested = [str(x) for x in requested_ids]
    results = {str(r.get("module_id")): r for r in module_results}
    by_status: dict[str, list[str]] = {"findings": [], "no_findings": [], "insufficient_inputs": []}
    for module_id, result in results.items():
        status = str((result.get("coverage") or {}).get("status") or "")
        if status in by_status:
            by_status[status].append(module_id)
    selected = set(requested)
    not_selected = sorted(m for m in registry if m not in selected)
    disabled = sorted(m for m in not_selected if not getattr(registry[m].metadata, "default_enabled", True))
    sufficient = len(by_status["findings"]) + len(by_status["no_findings"])
    completed = len(results)
    log_rows = {}
    for name in ("conn", "dns", "http", "ssl", "x509", "dhcp", "ntp", "arp", "modbus", "dnp3", "enip", "cip", "s7comm",
                 "bacnet", "ldap", "smb", "rdp", "ssh", "ftp", "snmp", "weird"):
        rows = _rows(context, name)
        if rows:
            log_rows[name] = rows
    undeclared = sorted(m for m, r in results.items() if not (r.get("coverage") or {}).get("inputs_declared", True))
    return {
        "modules_in_registry": len(registry),
        "modules_selected": len(selected),
        "modules_completed": completed,
        "modules_failed": len(list(module_errors)),
        "modules_not_selected": len(not_selected),
        "modules_disabled_by_default_and_not_selected": disabled,
        "with_findings": sorted(by_status["findings"]),
        "evaluated_without_findings": sorted(by_status["no_findings"]),
        "insufficient_inputs": sorted(by_status["insufficient_inputs"]),
        "sufficient_inputs_over_completed": f"{sufficient}/{completed}",
        "fired_over_completed": f"{len(by_status['findings'])}/{completed}",
        "modules_without_declared_inputs": undeclared,
        "zeek_log_rows": log_rows,
        "not_assessed": NOT_ASSESSED,
    }
