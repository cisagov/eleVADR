"""Counts shown for a report must mean the same thing everywhere and must not shrink when lists are limited.

A 943,626-connection capture was shown with "Connections 214" (counted from the 20,000 listed rows) and
"Services 131,396" (named services added to a total that already contained them).
"""
from __future__ import annotations

from types import SimpleNamespace

from backend.auth.report_store import _report_connection_count, _report_service_count
from backend.integration.report_builder import build_elevadr_report

PROFILE = {"id": "p", "name": "counts", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}


def _row(i: int, src: str, dst: str, dport: int, proto: str = "tcp", service: str = "", state: str = "SF") -> dict:
    return {
        "uid": f"C{i}", "timestamp": 1000.0 + i, "source_ip": src, "destination_ip": dst, "source_port": 40000 + i,
        "destination_port": dport, "protocol": proto, "service": service, "zeek_state": state, "duration": 0.1,
        "source_bytes": 10, "destination_bytes": 10, "history": "",
    }


def _build(rows):
    return build_elevadr_report(source_filename="x.pcap", profile=PROFILE, context=SimpleNamespace(connections=rows), module_results=[])


def _traffic():
    return [
        _row(1, "10.0.0.1", "10.0.0.2", 502, service="modbus"),
        _row(2, "10.0.0.1", "10.0.0.2", 502, service="modbus"),
        _row(3, "10.0.0.3", "10.0.0.2", 53, "udp", service="dns"),
        _row(4, "10.0.0.4", "10.0.0.2", 4444),  # no service name: "tcp/4444"
        _row(5, "10.0.0.5", "10.0.0.2", 4444),
        _row(6, "10.0.0.5", "10.0.0.2", 5353, "udp"),  # "udp/5353"
    ]


def test_named_and_unnamed_services_are_separate_groups_that_add_up() -> None:
    report = _build(_traffic())
    panel = report["modules"]["service_panel"]
    grouped = report["modules"]["service_count_panel"]["service_connections_count"]
    known = {item["name"] for item in grouped["known_services"]}
    unknown = set(grouped["unknown_services"])

    assert known == {"modbus", "dns"}
    assert unknown == {"tcp/4444", "udp/5353"}
    assert not known & unknown, "a service must not appear in both groups"
    assert grouped["unknown_services"] == {"tcp/4444": 2, "udp/5353": 1}  # connections per unnamed service
    assert (panel["num_known_services"], panel["num_unknown_services"]) == (2, 2)
    # the interface shows Services = known + unknown, so that sum must be the number of distinct services
    assert panel["num_known_services"] + panel["num_unknown_services"] == 4
    assert report["modules"]["service_count_panel"]["service_count"] == 4


def test_unique_connection_total_covers_the_whole_capture_even_when_the_list_is_limited(monkeypatch) -> None:
    rows = [_row(i, f"10.1.{i // 250}.{i % 250 + 1}", "10.0.0.2", 80, service="http") for i in range(600)]
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "50")
    limited = _build(rows)
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "0")
    unlimited = _build(rows)

    panel = limited["modules"]["connection_success_panel"]
    assert len(panel["connections"]) == 50
    assert limited["arch_insights"]["analysis_provenance"]["report_limits"]["connections"] == {"total": 600, "listed": 50}
    assert panel["summary"]["unique_connection_count"] == 600  # 600 different hosts, each talking to one server
    assert panel["summary"] == unlimited["modules"]["connection_success_panel"]["summary"]
    assert panel["summary"]["successful_count"] + panel["summary"]["unsuccessful_count"] == 600


def test_unique_connection_key_is_host_pair_and_protocol() -> None:
    rows = [
        _row(1, "10.0.0.1", "10.0.0.2", 80, service="http"),
        _row(2, "10.0.0.2", "10.0.0.1", 80, service="http"),  # same pair, opposite direction: the same connection
        _row(3, "10.0.0.1", "10.0.0.2", 53, "udp", service="dns"),  # same pair, different protocol: a second one
        _row(4, "10.0.0.1", "10.0.0.2", 443, service="ssl"),  # same pair and protocol again: still the first
        _row(5, "", "10.0.0.2", 80, service="http"),  # no source address: not counted
    ]
    assert _build(rows)["modules"]["connection_success_panel"]["summary"]["unique_connection_count"] == 2


def test_saved_report_library_counts_the_capture_not_the_limited_list() -> None:
    report = {
        "modules": {
            "service_count_panel": {"service_count": 123456, "service_connections_count": {
                "known_services": [{"name": "modbus", "port": 502, "count": 5}, {"name": "tcp/22", "port": 22, "count": 9}],
                "unknown_services": {"tcp/8080": 3},
            }},
            "connection_success_panel": {
                "summary": {"successful_count": 900, "unsuccessful_count": 43},
                "connections": [{} for _ in range(20)],
            },
        }
    }
    assert _report_connection_count(report) == 943
    assert _report_service_count(report) == 3  # distinct names across both groups, not the service_count observation total


def test_saved_report_library_counts_stay_right_for_both_service_layouts() -> None:
    old_layout = {"modules": {"service_count_panel": {"service_connections_count": {
        "known_services": [{"name": "dns", "port": 53, "count": 1}, {"name": "tcp/1", "port": 1, "count": 1}, {"name": "tcp/2", "port": 2, "count": 1}],
        "unknown_services": {}}}}}
    new_layout = {"modules": {"service_count_panel": {"service_connections_count": {
        "known_services": [{"name": "dns", "port": 53, "count": 1}], "unknown_services": {"tcp/1": 1, "tcp/2": 1}}}}}
    assert _report_service_count(old_layout) == _report_service_count(new_layout) == 3
    assert _report_connection_count({"modules": {"connection_success_panel": {"connections": [{}, {}, {}]}}}) == 3


def test_devices_say_how_many_were_seen_in_this_capture() -> None:
    """Hosts in the Detection Context asset list are listed even with no traffic; the panel must say how many."""
    profile = {**PROFILE, "assets": [{"ip": f"10.9.0.{i}", "role": "IT", "segment": "s"} for i in range(1, 4)] + [{"ip": "10.0.0.1", "role": "IT"}]}
    rows = [_row(1, "10.0.0.1", "10.0.0.2", 80, service="http"), _row(2, "10.0.0.3", "10.0.0.2", 80, service="http")]
    report = build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=[])
    panel = report["modules"]["device_panel"]

    assert panel["hosts"] == 6  # 3 listed only in the asset list + 10.0.0.1/2/3 seen in connections
    assert panel["observed_hosts"] == 3
    assert panel["inventory_only_hosts"] == 3
    assert panel["observed_hosts"] + panel["inventory_only_hosts"] == panel["hosts"]


def test_every_host_is_observed_when_there_is_no_asset_list() -> None:
    panel = _build(_traffic())["modules"]["device_panel"]
    assert panel["inventory_only_hosts"] == 0
    assert panel["observed_hosts"] == panel["hosts"] == 5
