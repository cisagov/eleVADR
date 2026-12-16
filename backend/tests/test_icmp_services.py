"""ICMP messages are named by type, not shown as a "service" on a "port" (Zeek stores type and code in the port fields)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.integration.report_builder import _icmp_service, build_elevadr_report


def icmp(source_type, destination_code=0, *, src="10.200.1.159", dst="10.50.1.10", protocol="icmp", **extra):
    return {
        "timestamp": 1000.0, "uid": f"I{source_type}{src}{dst}", "source_ip": src, "destination_ip": dst, "source_port": source_type,
        "destination_port": destination_code, "protocol": protocol, "service": "-", "zeek_state": "OTH", **extra,
    }


def tcp(port=502, service="modbus"):
    return {"timestamp": 1001.0, "uid": f"T{port}", "source_ip": "10.50.1.10", "destination_ip": "10.50.1.52", "source_port": 49488,
            "destination_port": port, "protocol": "tcp", "service": service, "zeek_state": "SF"}


def report(rows):
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    return build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=[])


@pytest.mark.parametrize("message_type, expected", [
    (8, "icmp/echo-request"), (0, "icmp/echo-reply"), (13, "icmp/timestamp-request"), (14, "icmp/timestamp-reply"),
    (3, "icmp/destination-unreachable"), (11, "icmp/time-exceeded"), (99, "icmp/type-99"),
])
def test_icmp_v4_messages_are_named_by_type(message_type, expected) -> None:
    assert _icmp_service(icmp(message_type)) == expected


@pytest.mark.parametrize("message_type, expected", [
    (128, "icmp/echo-request"), (135, "icmp/neighbor-solicitation"), (134, "icmp/router-advertisement"), (3, "icmp/time-exceeded"), (250, "icmp/type-250"),
])
def test_icmp_v6_uses_its_own_numbering(message_type, expected) -> None:
    assert _icmp_service(icmp(message_type, src="fe80::1", dst="ff02::2")) == expected


def test_a_row_without_a_type_is_just_icmp() -> None:
    assert _icmp_service({"source_port": None, "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"}) == "icmp"


def test_the_report_counts_icmp_by_type_and_gives_it_no_port() -> None:
    rows = [icmp(13, 14), icmp(13, 14, src="10.200.1.160"), icmp(8, 0), tcp()]
    data = report(rows)
    grouped = data["modules"]["service_count_panel"]["service_connections_count"]
    named = {item["name"]: item for item in grouped["known_services"]}
    assert named["icmp/timestamp-request"] == {"name": "icmp/timestamp-request", "port": None, "count": 2}
    assert named["icmp/echo-request"]["port"] is None and named["icmp/echo-request"]["count"] == 1
    assert named["modbus"]["port"] == 502, "real ports are untouched"
    assert "icmp/14" not in named and not any(name.startswith("icmp/") and name[5:].isdigit() for name in named)
    assert data["modules"]["service_count_panel"]["service_count"] == 3
    assert "icmp/timestamp-request" not in grouped["unknown_services"], "a named ICMP message is not an unnamed service"


def test_icmp_connections_in_the_list_carry_no_ports() -> None:
    data = report([icmp(13, 14), tcp()])
    rows = {row["service.name"]: row for row in data["modules"]["connection_success_panel"]["connections"]}
    assert rows["icmp/timestamp-request"]["src_endpoint.port"] is None and rows["icmp/timestamp-request"]["dst_endpoint.port"] is None
    assert rows["modbus"]["dst_endpoint.port"] == 502 and rows["modbus"]["src_endpoint.port"] == 49488
    assert rows["icmp/timestamp-request"]["connection_info.protocol_name"] == "icmp"


def test_a_service_zeek_did_name_is_kept_and_non_icmp_is_unchanged() -> None:
    named = icmp(8, 0, service="icmp-custom")
    assert report([named])["modules"]["service_count_panel"]["service_connections_count"]["known_services"][0]["name"] == "icmp-custom"
    data = report([tcp(2222, "-"), tcp(44818, "-")])
    assert data["modules"]["service_count_panel"]["service_connections_count"]["unknown_services"] == {"tcp/2222": 1, "tcp/44818": 1}


def test_devices_list_the_icmp_services_they_used_by_name() -> None:
    data = report([icmp(13, 14)])
    sent = {service for device in data["modules"]["it_devices"] for service in device["sent_services"]}
    assert sent == {"icmp/timestamp-request"}
