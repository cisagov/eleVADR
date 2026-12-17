from __future__ import annotations

import json
from types import SimpleNamespace

from backend.integration.report_builder import build_elevadr_report

PROFILE = {"id": "p", "name": "limits", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}


def _ip(i: int) -> str:
    return f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"


def _connections(count: int, hosts: int = 40000):
    rows = []
    for i in range(count):
        rows.append({
            "uid": f"C{i}", "timestamp": 1000.0 + i * 0.1, "source_ip": _ip(i % hosts + 1), "destination_ip": "10.250.1.10",
            "source_port": 8, "destination_port": 0, "protocol": "icmp", "service": "", "zeek_state": "OTH" if i % 5 else "S0",
            "duration": 0.0, "source_bytes": 64 + (i % 50), "destination_bytes": 0, "history": "",
        })
    return rows


def _build(rows, findings=None):
    results = [{"module_id": "m", "findings": findings or []}] if findings else []
    return build_elevadr_report(source_filename="x.pcap", profile=PROFILE, context=SimpleNamespace(connections=rows), module_results=results)


def _limits(report):
    return report["arch_insights"]["analysis_provenance"].get("report_limits")


def test_a_normal_capture_is_not_limited(monkeypatch) -> None:
    monkeypatch.delenv("ELEVADR_REPORT_MAX_CONNECTIONS", raising=False)
    report = _build(_connections(3000, hosts=500))
    assert _limits(report) is None
    assert len(report["modules"]["connection_success_panel"]["connections"]) == 3000


def test_long_lists_are_limited_but_every_total_covers_the_whole_capture(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "500")
    monkeypatch.setenv("ELEVADR_REPORT_MAX_DEVICES", "100")
    monkeypatch.setenv("ELEVADR_REPORT_MAX_PATHS", "50")
    rows = _connections(3000, hosts=2000)
    full = _build(rows)  # with the limits above this is limited too; compare against an unlimited run
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "0")
    monkeypatch.setenv("ELEVADR_REPORT_MAX_DEVICES", "0")
    monkeypatch.setenv("ELEVADR_REPORT_MAX_PATHS", "0")
    unlimited = _build(rows)
    assert _limits(unlimited) is None

    limits = _limits(full)
    assert limits["connections"] == {"total": 3000, "listed": 500}
    assert limits["devices"]["listed"] == 100 and limits["devices"]["total"] == 2001
    assert "outbound_paths" not in limits  # this traffic goes to a private address, so there are no outbound paths to limit
    panel = full["modules"]["connection_success_panel"]
    assert len(panel["connections"]) == 500
    # totals, counts and summaries are exactly what an unlimited report says
    assert panel["summary"] == unlimited["modules"]["connection_success_panel"]["summary"]
    assert full["modules"]["device_panel"] == unlimited["modules"]["device_panel"]
    assert full["executive_summary"] == unlimited["executive_summary"]
    assert full["modules"]["service_count_panel"] == unlimited["modules"]["service_count_panel"]
    listed_devices = sum(len(full["modules"][k]) for k in ("ot_devices", "it_devices", "edge_devices"))
    assert listed_devices == 100


def test_connections_in_findings_and_ot_services_are_kept_ahead_of_the_rest(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "100")
    rows = _connections(2000, hosts=1000)
    rows[1500].update(source_ip="192.168.9.9", destination_ip="192.168.9.20", destination_port=502, service="modbus", source_bytes=1, destination_bytes=1)
    rows[1700].update(source_ip="172.16.5.5", destination_ip="172.16.5.6", destination_port=80, service="http", source_bytes=1, destination_bytes=1)
    findings = [{"title": "t", "severity": "high", "devices": ["172.16.5.5"], "summary": "s", "services": [], "tags": []}]
    report = _build(rows, findings)
    listed = report["modules"]["connection_success_panel"]["connections"]
    sources = [c["src_endpoint.ip"] for c in listed]
    assert "192.168.9.9" in sources, "an OT-service connection must survive the limit even with tiny traffic"
    assert "172.16.5.5" in sources, "a connection involving a host named in a finding must survive"
    assert len(listed) == 100


def test_listed_connections_keep_their_time_order(monkeypatch) -> None:
    rows = _connections(2000, hosts=900)
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "0")
    everything = [json.dumps(c, sort_keys=True) for c in _build(rows)["modules"]["connection_success_panel"]["connections"]]
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "300")
    listed = [json.dumps({k: v for k, v in c.items() if k != "record_count"}, sort_keys=True) for c in _build(rows)["modules"]["connection_success_panel"]["connections"]]
    assert len(listed) == 300
    position = 0
    for item in listed:  # the limited list must be a subsequence of the full one, in the same order
        position = everything.index(item, position) + 1


def test_busiest_outbound_paths_are_kept_when_paths_are_limited(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_PATHS", "40")
    rows = []
    for i in range(1500):  # one private host calling many distinct public addresses
        rows.append({"uid": f"C{i}", "timestamp": 1000.0 + i, "source_ip": "10.1.1.1", "destination_ip": f"203.0.{(i >> 8) & 255}.{i & 255}",
                     "source_port": 40000, "destination_port": 443, "protocol": "tcp", "service": "ssl", "zeek_state": "SF", "duration": 1.0,
                     "source_bytes": 10, "destination_bytes": 10, "history": ""})
    for i in range(30):  # one destination contacted far more often than the others
        rows.append({"uid": f"D{i}", "timestamp": 5000.0 + i, "source_ip": "10.1.1.1", "destination_ip": "93.184.216.34", "source_port": 41000 + i,
                     "destination_port": 443, "protocol": "tcp", "service": "ssl", "zeek_state": "SF", "duration": 1.0, "source_bytes": 10,
                     "destination_bytes": 10, "history": ""})
    report = _build(rows)
    paths = report["modules"]["suspicious_outbound_connections_panel"]
    assert len(paths) == 40
    assert any(p["dst_endpoint.ip"] == "93.184.216.34" and p["count"] == 30 for p in paths)
    assert _limits(report)["outbound_paths"] == {"total": 1501, "listed": 40}


def test_devices_in_findings_and_ot_hosts_are_kept_when_devices_are_limited(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_DEVICES", "50")
    rows = _connections(1500, hosts=1500)
    rows[10].update(source_ip="172.16.1.1")
    profile = dict(PROFILE, assets=[{"ip": "10.7.7.7", "role": "OT", "assetType": "PLC", "source": "user"}])
    rows[11].update(source_ip="10.7.7.7")
    results = [{"module_id": "m", "findings": [{"title": "t", "severity": "low", "devices": ["172.16.1.1"], "summary": "s", "services": [], "tags": []}]}]
    report = build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=results)
    listed = {ip for k in ("ot_devices", "it_devices", "edge_devices") for d in report["modules"][k] for ip in d["ip_addresses"]}
    assert "172.16.1.1" in listed and "10.7.7.7" in listed and len(listed) == 50


def test_zero_removes_a_limit_and_a_bad_value_falls_back_to_the_default(monkeypatch) -> None:
    rows = _connections(1200, hosts=1200)
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "not a number")
    assert _limits(_build(rows)) is None  # 1,200 is far below the default of 20,000
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "100")
    assert _limits(_build(rows))["connections"]["listed"] == 100
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "0")
    assert _limits(_build(rows)) is None


def test_a_flood_sized_report_stays_small(monkeypatch) -> None:
    for name in ("ELEVADR_REPORT_MAX_CONNECTIONS", "ELEVADR_REPORT_MAX_DEVICES", "ELEVADR_REPORT_MAX_PATHS"):
        monkeypatch.delenv(name, raising=False)
    report = _build(_connections(60000, hosts=60000))
    size = len(json.dumps(report, separators=(",", ":")))
    assert size < 12_000_000, f"{size / 1e6:.0f} MB (about 25 MB before the limits)"
    limits = _limits(report)
    assert limits["connections"] == {"total": 60000, "listed": 20000}
    assert limits["devices"]["total"] == 60001


def _row(uid, src, dst, port, service, nbytes, stamp):
    return {"uid": uid, "timestamp": stamp, "source_ip": src, "destination_ip": dst, "source_port": 40000 + int(stamp) % 1000,
            "destination_port": port, "protocol": "tcp", "service": service, "zeek_state": "SF", "duration": 1.0,
            "source_bytes": nbytes, "destination_bytes": nbytes, "history": ""}


def test_a_quiet_connection_is_listed_even_when_chatty_ones_fill_the_limit(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "50")
    monkeypatch.delenv("ELEVADR_REPORT_MAX_UNIQUE_CONNECTIONS", raising=False)
    rows = [_row(f"A{i}", "10.0.0.1", "10.0.0.2", 80, "http", 100_000, 1000.0 + i) for i in range(2000)]  # one very chatty connection
    rows += [_row(f"B{i}", f"10.0.1.{i}", "10.0.0.3", 8080, "http-alt", 10, 5000.0 + i) for i in range(1, 11)]  # ten quiet ones
    report = _build(rows)
    listed = report["modules"]["connection_success_panel"]["connections"]
    quiet = {c["src_endpoint.ip"] for c in listed if c["dst_endpoint.ip"] == "10.0.0.3"}
    assert quiet == {f"10.0.1.{i}" for i in range(1, 11)}
    assert len(listed) == 50
    chatty = [c for c in listed if c["dst_endpoint.ip"] == "10.0.0.2"]
    assert chatty and all(c["record_count"] == 2000 for c in chatty)  # the full number of records, not the listed ones
    assert all(c["record_count"] == 1 for c in listed if c["dst_endpoint.ip"] == "10.0.0.3")
    assert "connection_paths" not in _limits(report)  # all 11 distinct connections are listed


def test_distinct_connections_beyond_the_unique_limit_are_reported(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "100")
    monkeypatch.setenv("ELEVADR_REPORT_MAX_UNIQUE_CONNECTIONS", "20")
    rows = [_row(f"C{i}", f"10.0.{i // 200}.{i % 200}", "10.9.9.9", 443, "ssl", 10 + i, 1000.0 + i) for i in range(300)]
    limits = _limits(_build(rows))
    assert limits["connections"] == {"total": 300, "listed": 100}
    assert limits["connection_paths"] == {"total": 300, "listed": 100}  # the spare room is filled with the busiest of the rest


def test_a_unique_limit_of_zero_lists_every_distinct_connection(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "10")
    monkeypatch.setenv("ELEVADR_REPORT_MAX_UNIQUE_CONNECTIONS", "0")
    rows = [_row(f"D{i}", f"10.1.0.{i}", "10.1.1.1", 22, "ssh", 1, 1000.0 + i) for i in range(1, 61)]
    report = _build(rows)
    assert len(report["modules"]["connection_success_panel"]["connections"]) == 60
    assert "connection_paths" not in _limits(report)


def test_every_source_and_destination_pair_keeps_a_path_when_paths_are_limited(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_PATHS", "20")
    rows = []
    for port in range(100):  # one pair using a hundred services, each used a lot
        for i in range(5):
            rows.append(_row(f"P{port}-{i}", "10.1.1.1", "93.184.216.34", 1000 + port, "ssl", 10, 1000.0 + port * 10 + i))
    for i in range(15):  # fifteen other pairs with one quiet connection each
        rows.append(_row(f"Q{i}", "10.1.1.1", f"45.33.32.{i + 1}", 443, "ssl", 10, 9000.0 + i))
    paths = _build(rows)["modules"]["suspicious_outbound_connections_panel"]
    assert {p["dst_endpoint.ip"] for p in paths} >= {f"45.33.32.{i + 1}" for i in range(15)}
    assert len(paths) == 20
