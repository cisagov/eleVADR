"""Unanswered SYNs between internal hosts are probes, not proof that a service is reachable or in use."""

from __future__ import annotations

import pytest

from backend.integration.detector_runtime import ensure_detector_package
from elevadr_modules.zeek.parser import _normalize_row

SEGMENTS = [
    {"cidr": "10.200.1.0/24", "name": "Corp", "role": "Enterprise"},
    {"cidr": "10.50.1.0/24", "name": "Plant", "role": "OT"},
]
SCANNER, TARGET = "10.200.1.234", "10.50.1.10"


def row(port: int, state: str, **fields):
    base = {"ts": 1000.0, "uid": f"C{port}{state}", "id.orig_h": SCANNER, "id.orig_p": 44000 + port % 1000, "id.resp_h": TARGET,
            "id.resp_p": port, "proto": "tcp", "service": "-", "conn_state": state, "history": "S" if state == "S0" else "ShADadfF"}
    base.update(fields)
    return _normalize_row(base, "conn")


POLICY_KEYS = {
    "database_service_exposed": "database_exposure_policy",
    "remote_access_tool_exposure": "remote_access_tool_policy",
    "netbios_smbv1_exposure": "netbios_smbv1_policy",
}


def run(module_id: str, rows, **policy):
    context_type, modules, _ = ensure_detector_package()
    metadata = {"segments": SEGMENTS}
    if policy:
        metadata[POLICY_KEYS[module_id]] = policy
    result = modules[module_id].analyze(context_type(connections=rows, metadata=metadata))
    return result


def titles(result):
    return [getattr(f, "title", None) or f["title"] for f in result.findings]


# (module, a port it looks for, text expected in the finding when the connection was answered)
CASES = [
    ("database_service_exposed", 1433, "SQL Server"),
    ("remote_access_tool_exposure", 4899, "Radmin"),
    ("netbios_smbv1_exposure", 139, "NetBIOS"),
]


@pytest.mark.parametrize("module_id, port, text", CASES)
def test_an_answered_connection_across_segments_is_still_reported(module_id, port, text) -> None:
    assert any(text in t for t in titles(run(module_id, [row(port, "SF")])))


@pytest.mark.parametrize("state", ["S0", "REJ", "RSTOS0", "SH"])
@pytest.mark.parametrize("module_id, port, text", CASES)
def test_an_unanswered_attempt_across_segments_is_not_reported(module_id, port, text, state) -> None:
    result = run(module_id, [row(port, state)])
    assert titles(result) == []
    assert result.metrics["internal_attempts_not_counted_as_reachable"] == 1


@pytest.mark.parametrize("state", ["OTH", ""])
@pytest.mark.parametrize("module_id, port, text", CASES)
def test_an_ambiguous_connection_is_still_reported(module_id, port, text, state) -> None:
    """A capture that began mid-stream cannot be shown to be unanswered, so it is kept."""
    assert any(text in t for t in titles(run(module_id, [row(port, state)])))


@pytest.mark.parametrize("module_id, port, text", CASES)
def test_a_scan_with_one_answered_port_reports_only_that_port(module_id, port, text) -> None:
    rows = [row(port, "S0", **{"id.orig_p": 40000 + i}) for i in range(20)]
    assert titles(run(module_id, rows)) == []
    assert titles(run(module_id, rows + [row(port, "SF", **{"id.orig_p": 41000})]))


@pytest.mark.parametrize("module_id, port, text", CASES)
def test_the_policy_can_turn_the_check_off(module_id, port, text) -> None:
    result = run(module_id, [row(port, "S0")], require_established_internal=False)
    assert any(text in t for t in titles(result))


def _report(rows):
    from types import SimpleNamespace

    from backend.integration.report_builder import build_elevadr_report

    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    return build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=[])


def test_ports_that_only_received_unanswered_attempts_are_not_counted_as_services() -> None:
    rows = [row(port, "S0") for port in range(1000, 1100)]  # a scan: 100 ports, nothing answered
    rows += [row(102, "SF", **{"id.orig_p": 40000 + i}) for i in range(5)]  # one real service
    rows += [row(445, "S0"), row(445, "SF")]  # a port that answered once is a service
    report = _report(rows)

    grouped = report["modules"]["service_count_panel"]["service_connections_count"]
    assert set(grouped["unknown_services"]) == {"tcp/102", "tcp/445"}
    assert len(grouped["unanswered_probe_services"]) == 100
    assert sum(grouped["unanswered_probe_services"].values()) == 100
    assert report["modules"]["service_count_panel"]["service_count"] == 2
    assert report["modules"]["service_panel"]["num_unknown_services"] == 2
    summary = report["overview"]["executive_summary"]["service_summary"] if "overview" in report else report["executive_summary"]["service_summary"]
    assert "2 distinct service name(s)" in summary and "100 TCP port(s) only received unanswered attempts" in summary
    # nothing is lost: the connection list and totals still cover every attempt
    assert report["modules"]["connection_success_panel"]["summary"]["unsuccessful_count"] == 101


def test_no_probe_group_when_every_port_answered_and_udp_is_never_called_a_probe() -> None:
    rows = [row(102, "SF"), row(53, "S0", proto="udp", service="dns")]
    udp_unnamed = row(9999, "S0", proto="udp")
    report = _report(rows + [udp_unnamed])
    grouped = report["modules"]["service_count_panel"]["service_connections_count"]
    assert "unanswered_probe_services" not in grouped
    assert "udp/9999" in grouped["unknown_services"]
