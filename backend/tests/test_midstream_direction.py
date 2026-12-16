"""Connections a capture picked up mid-stream are recorded backwards by Zeek; the parser turns them around.

Seen in a real 7-hour S7comm capture: 2,577 connection records had the PLC (port 102) as the originator and the
client's ephemeral port as the destination port, which produced about 2,500 "new services" and a "port scan from the
PLC to its own client". Records below mirror that capture.
"""
from __future__ import annotations

import collections
from pathlib import Path

import pytest

from backend.integration.report_builder import build_elevadr_report
from elevadr_modules.zeek import parser
from elevadr_modules.zeek.parser import _normalize_row, load_zeek_directory

PLC, CLIENT = "10.10.10.10", "10.10.10.30"


def conn(**fields):
    row = {"ts": 1000.0, "uid": "C1", "id.orig_h": CLIENT, "id.orig_p": 50001, "id.resp_h": PLC, "id.resp_p": 102,
           "proto": "tcp", "service": "-", "history": "ShADadfF", "conn_state": "SF", "orig_bytes": 10, "resp_bytes": 20,
           "orig_pkts": 3, "resp_pkts": 4}
    row.update(fields)
    return row


def reversed_row(port: int = 50560, **fields):
    return conn(**{"id.orig_h": PLC, "id.orig_p": 102, "id.resp_h": CLIENT, "id.resp_p": port, "history": "DTR",
                   "conn_state": "OTH", "orig_bytes": 120, "resp_bytes": 7, "orig_pkts": 1, "resp_pkts": 2, **fields})


def test_a_backwards_midstream_connection_is_turned_around_completely() -> None:
    row = _normalize_row(reversed_row(history="Da"), "conn")
    assert (row["source_ip"], row["source_port"], row["destination_ip"], row["destination_port"]) == (CLIENT, 50560, PLC, 102)
    assert (row["source_bytes"], row["destination_bytes"]) == (7, 120)
    assert (row["source_packets"], row["destination_packets"]) == (2, 1)
    assert row["history"] == "dA"  # originator letters are upper case
    assert row["orientation_corrected"] is True
    # Zeek's own field names agree with the normalized ones
    assert (row["id.orig_h"], row["id.orig_p"], row["id.resp_h"], row["id.resp_p"]) == (CLIENT, 50560, PLC, 102)
    assert (row["orig_bytes"], row["resp_bytes"], row["orig_pkts"], row["resp_pkts"]) == (7, 120, 2, 1)


def test_correcting_twice_changes_nothing() -> None:
    once = _normalize_row(reversed_row(), "conn")
    assert _normalize_row(dict(once), "conn") == once


@pytest.mark.parametrize(
    "fields, why",
    [
        ({}, "a normal connection with a handshake"),
        ({"history": "ShADadfF", "id.orig_h": PLC, "id.orig_p": 102, "id.resp_h": CLIENT, "id.resp_p": 50560}, "handshake seen: Zeek's direction is reliable"),
        ({"history": "^hADadfR", "id.orig_h": PLC, "id.orig_p": 102, "id.resp_h": CLIENT, "id.resp_p": 50560}, "Zeek already flipped it"),
        ({"history": "Dh", "id.orig_h": PLC, "id.orig_p": 102, "id.resp_h": CLIENT, "id.resp_p": 50560}, "SYN-ACK seen"),
        ({"proto": "udp", "history": "D", "id.orig_h": PLC, "id.orig_p": 102, "id.resp_h": CLIENT, "id.resp_p": 50560}, "not TCP"),
        ({"history": "DTR", "id.orig_p": 50001, "id.resp_p": 50002}, "both ports ephemeral: no way to tell"),
        ({"history": "DTR", "id.orig_p": 80, "id.resp_p": 443}, "both ports service-range: no way to tell"),
        ({"history": "DTR", "id.orig_p": 50001, "id.resp_p": 102}, "already client -> server"),
        ({"history": "-", "id.orig_h": PLC, "id.orig_p": 102, "id.resp_p": 50560}, "no usable history"),
        ({"history": "", "id.orig_h": PLC, "id.orig_p": 102, "id.resp_p": 50560}, "empty history"),
        ({"id.orig_p": 102, "id.resp_p": "not-a-port", "history": "DTR"}, "unreadable port"),
        # A real MicroLogix capture: client 10.200.1.18:3479 -> EtherNet/IP server :44818, no handshake. 44818 is numerically
        # inside the Linux ephemeral range, and this record was once turned around wrongly because of it.
        ({"id.orig_p": 3479, "id.resp_p": 44818, "history": "DTdtTttTTtAtT"}, "client to EtherNet/IP: 44818 is a server port"),
        ({"id.orig_p": 40000, "id.resp_p": 47808, "history": "DTdt"}, "client to BACnet 47808"),
        ({"id.orig_p": 40000, "id.resp_p": 34962, "history": "DTdt"}, "client to PROFINET 34962"),
        ({"id.orig_p": 7000, "id.resp_p": 40000, "history": "DTR"}, "neither is a known server port and 40000 is below the dynamic range"),
    ],
)
def test_it_leaves_alone_everything_it_cannot_be_sure_about(fields, why) -> None:
    raw = conn(**fields)
    row = _normalize_row(dict(raw), "conn")
    assert "orientation_corrected" not in row, why
    assert (row["source_ip"], row["source_port"], row["destination_port"]) == (raw["id.orig_h"], raw["id.orig_p"], raw["id.resp_p"]), why


def test_only_the_conn_log_is_corrected() -> None:
    row = _normalize_row({"id.orig_h": PLC, "id.orig_p": 102, "id.resp_h": CLIENT, "id.resp_p": 50560, "proto": "tcp", "history": "DTR"}, "dns")
    assert row["source_ip"] == PLC and "orientation_corrected" not in row


def test_loading_a_zeek_directory_corrects_the_connections(tmp_path: Path) -> None:
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "conn_state", "history", "orig_bytes", "resp_bytes"]
    rows = [
        ["1000.0", "C1", CLIENT, "50001", PLC, "102", "tcp", "-", "SF", "ShADadfF", "10", "20"],
        ["1001.0", "C2", PLC, "102", CLIENT, "50560", "tcp", "-", "OTH", "DTR", "120", "7"],
    ]
    text = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n"
    text += "#fields\t" + "\t".join(fields) + "\n#types\t" + "\t".join(["time", "string", "addr", "port", "addr", "port", "enum", "string", "string", "string", "count", "count"]) + "\n"
    text += "\n".join("\t".join(row) for row in rows) + "\n"
    (tmp_path / "conn.log").write_text(text, encoding="utf-8")
    connections = load_zeek_directory(tmp_path).connections
    assert [(c["source_ip"], c["destination_ip"], c["destination_port"]) for c in connections] == [(CLIENT, PLC, 102), (CLIENT, PLC, 102)]
    assert [bool(c.get("orientation_corrected")) for c in connections] == [False, True]


def test_the_report_counts_one_service_not_one_per_client_port_and_says_what_it_did() -> None:
    from types import SimpleNamespace

    raw = [conn(uid=f"N{i}", **{"id.orig_p": 40000 + i}) for i in range(5)] + [reversed_row(50000 + i, uid=f"R{i}") for i in range(40)]
    connections = [_normalize_row(dict(r), "conn") for r in raw]
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    report = build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=connections), module_results=[])

    grouped = report["modules"]["service_count_panel"]["service_connections_count"]
    assert grouped["unknown_services"] == {"tcp/102": 45}, "every connection is to the PLC on port 102"
    assert report["modules"]["service_panel"]["num_unknown_services"] == 1
    assert report["modules"]["connection_success_panel"]["summary"]["unique_connection_count"] == 1
    assert report["arch_insights"]["analysis_provenance"]["orientation_corrected_connections"] == 40


def test_no_provenance_note_when_nothing_was_turned_around() -> None:
    from types import SimpleNamespace

    connections = [_normalize_row(conn(uid=f"N{i}"), "conn") for i in range(3)]
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    report = build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=connections), module_results=[])
    assert "orientation_corrected_connections" not in report["arch_insights"]["analysis_provenance"]


def _service_emergence_findings(monkeypatch, correct: bool) -> list:
    from backend.integration.detector_runtime import ensure_detector_package

    context_type, modules, _ = ensure_detector_package()
    if not correct:
        monkeypatch.setattr(parser, "_correct_midstream_direction", lambda row: row)
    rows = []
    for i in range(120):  # one conversation over ~20 minutes: normal connections plus mid-stream ones
        rows.append(conn(ts=1000.0 + i * 10, uid=f"N{i}", **{"id.orig_p": 40000 + i, "history": "ShADadfF"}))
        rows.append(reversed_row(52000 + i, ts=1000.0 + i * 10 + 1, uid=f"R{i}"))
    connections = [_normalize_row(dict(r), "conn") for r in rows]
    metadata = {"segments": [{"cidr": "10.10.10.0/24", "name": "OT", "role": "OT"}], "service_baseline_policy": {"group_services_per_host": False}}
    result = modules["new_service_emergence_ot"].analyze(context_type(connections=connections, metadata=metadata))
    return list(result.findings if hasattr(result, "findings") else result.get("findings", []))


def test_a_plc_conversation_no_longer_reports_a_new_service_per_client_port(monkeypatch) -> None:
    broken = _service_emergence_findings(monkeypatch, correct=False)
    ports = collections.Counter(p for f in broken for p in (getattr(f, "ports", None) or f.get("ports", [])))
    assert len(broken) > 50 and all(p >= 32768 for p in ports), "the unfixed parser reproduces the flood of client-port findings"
    monkeypatch.undo()
    assert _service_emergence_findings(monkeypatch, correct=True) == []


@pytest.mark.parametrize(
    "orig_port, resp_port, expected",
    [
        (102, 50560, True),  # PLC first, client ephemeral port (the 4SICS pattern)
        (102, 40000, True),  # a Linux client port is below the dynamic range but 102 is a known server port
        (44818, 3479, True),  # EtherNet/IP server recorded as originator
        (47808, 51000, True),
        (7000, 52000, True),  # neither known; the responder is in the dynamic range
        (3479, 44818, False),  # already client -> EtherNet/IP server
        (50001, 102, False),
        (7000, 40000, False),  # neither known and not in the dynamic range: not sure, leave alone
        (80, 443, False),  # both known server ports
        (50001, 50002, False),
    ],
)
def test_direction_rule_for_each_kind_of_port_pair(orig_port: int, resp_port: int, expected: bool) -> None:
    assert parser._originator_is_server(orig_port, resp_port) is expected


def test_the_known_server_ports_include_the_industrial_ones_that_look_ephemeral() -> None:
    assert {44818, 47808, 34962, 34963, 34964, 18245, 20000, 102, 502, 2404, 4840} <= parser.KNOWN_SERVER_PORTS
    assert all(1 <= port <= 65535 for port in parser.KNOWN_SERVER_PORTS)


def test_a_reversed_ethernet_ip_connection_is_turned_around() -> None:
    row = _normalize_row(conn(**{"id.orig_h": "10.50.1.54", "id.orig_p": 44818, "id.resp_h": "10.200.1.18", "id.resp_p": 3479, "history": "dtDTtTT"}), "conn")
    assert (row["source_ip"], row["source_port"], row["destination_ip"], row["destination_port"]) == ("10.200.1.18", 3479, "10.50.1.54", 44818)


def test_a_capture_with_no_timing_is_flagged_and_a_normal_one_is_not() -> None:
    from types import SimpleNamespace

    def build(timestamps):
        rows = [_normalize_row(conn(ts=t, uid=f"U{i}", **{"id.orig_p": 40000 + i}), "conn") for i, t in enumerate(timestamps)]
        profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
        report = build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=[])
        return report["arch_insights"]["analysis_provenance"]

    assert build([0.0] * 30).get("capture_has_no_timing") is True
    assert "capture_has_no_timing" not in build([1000.0 + i for i in range(30)])
    assert "capture_has_no_timing" not in build([0.0] * 3)  # too few connections to say


def _report_with_findings(timestamps, findings):
    from types import SimpleNamespace

    rows = [_normalize_row(conn(ts=t, uid=f"U{i}", **{"id.orig_p": 40000 + i}), "conn") for i, t in enumerate(timestamps)]
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    return build_elevadr_report(
        source_filename="x.pcap",
        profile=profile,
        context=SimpleNamespace(connections=rows),
        module_results=[{"module_id": f["module_id"], "findings": [f]} for f in findings],
    )["arch_insights"]["detector_findings"]


def _finding(module_id: str) -> dict:
    return {"module_id": module_id, "title": module_id, "severity": "medium", "summary": "s"}


def test_time_dependent_findings_are_marked_when_the_capture_has_no_timing() -> None:
    findings = _report_with_findings([0.0] * 30, [_finding("tcp_reset_abort_surge"), _finding("unknown_rogue_devices")])
    by_id = {f["module_id"]: f for f in findings}
    assert by_id["tcp_reset_abort_surge"].get("timing_unreliable") is True
    assert "timing_unreliable" not in by_id["unknown_rogue_devices"]


def test_no_finding_is_marked_when_the_capture_has_real_timing() -> None:
    findings = _report_with_findings([1000.0 + i for i in range(30)], [_finding("tcp_reset_abort_surge")])
    assert all("timing_unreliable" not in f for f in findings)


def test_every_time_dependent_module_is_a_real_detector() -> None:
    from backend.integration.detector_runtime import ensure_detector_package
    from backend.integration.report_builder import TIME_DEPENDENT_MODULES

    _, modules, _ = ensure_detector_package()
    registry_ids = set(modules) if isinstance(modules, dict) else {getattr(m, "id", None) for m in modules}
    registry_ids.discard(None)
    assert registry_ids, "could not read detector ids from the registry"
    assert TIME_DEPENDENT_MODULES <= registry_ids, sorted(TIME_DEPENDENT_MODULES - registry_ids)
