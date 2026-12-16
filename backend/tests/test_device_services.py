"""A device lists the services it used, busiest first and capped, and scan probes are not services."""

from __future__ import annotations

from types import SimpleNamespace

from backend.integration.report_builder import MAX_DEVICE_SERVICES, build_elevadr_report

SCANNER, TARGET, CLIENT = "10.200.1.234", "10.50.1.10", "10.200.1.20"


def conn(src, dst, port, state, uid, service="-", proto="tcp"):
    return {"timestamp": 1000.0, "uid": uid, "source_ip": src, "destination_ip": dst, "source_port": 40000 + (hash(uid) % 1000),
            "destination_port": port, "protocol": proto, "service": service, "zeek_state": state, "history": "S" if state == "S0" else "ShADadfF"}


def report(rows):
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    return build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=[])


def devices(data):
    found = {}
    for group in ("ot_devices", "it_devices", "edge_devices"):
        for device in data["modules"][group]:
            found[device["ip_addresses"][0]] = device
    return found


def test_ports_that_only_received_unanswered_attempts_are_not_listed_as_services_on_either_device() -> None:
    rows = [conn(SCANNER, TARGET, port, "S0", f"s{port}") for port in range(1, 3001)]
    rows += [conn(CLIENT, TARGET, 502, "SF", "m1", "modbus"), conn(SCANNER, TARGET, 22, "SF", "ssh1", "ssh")]
    found = devices(report(rows))
    assert found[TARGET]["incoming_services"] == ["modbus", "ssh"]
    assert found[SCANNER]["sent_services"] == ["ssh"]
    assert "incoming_services_total" not in found[TARGET] and "sent_services_total" not in found[SCANNER]


def test_a_host_that_was_only_probed_is_still_counted_as_observed() -> None:
    data = report([conn(SCANNER, TARGET, port, "S0", f"s{port}") for port in range(1, 50)])
    panel = data["modules"]["device_panel"]
    assert panel["observed_hosts"] == 2 and panel["inventory_only_hosts"] == 0
    assert devices(data)[TARGET]["incoming_services"] == []


def test_a_busy_server_lists_its_busiest_services_up_to_the_cap_and_says_how_many_there_were() -> None:
    total = MAX_DEVICE_SERVICES + 120
    rows = []
    for port in range(1, total + 1):
        for repeat in range(3 if port <= 10 else 1):  # ports 1 to 10 are the busiest
            rows.append(conn(CLIENT, TARGET, port, "SF", f"c{port}-{repeat}"))
    data = report(rows)
    server = devices(data)[TARGET]
    assert len(server["incoming_services"]) == MAX_DEVICE_SERVICES
    assert server["incoming_services_total"] == total
    assert server["incoming_services"] == sorted(server["incoming_services"]), "listed alphabetically, whichever were kept"
    assert set(f"tcp/{n}" for n in range(1, 11)) <= set(server["incoming_services"]), "the busiest are always kept"
    assert devices(data)[CLIENT]["sent_services_total"] == total
    limit = data["arch_insights"]["analysis_provenance"]["report_limits"]["device_services"]
    assert limit == {"total": 2 * total, "listed": 2 * MAX_DEVICE_SERVICES}


def test_ties_are_broken_by_name_so_the_list_is_the_same_every_time() -> None:
    rows = [conn(CLIENT, TARGET, port, "SF", f"c{port}") for port in range(1, MAX_DEVICE_SERVICES + 50)]
    first = devices(report(rows))[TARGET]["incoming_services"]
    second = devices(report(list(reversed(rows))))[TARGET]["incoming_services"]
    assert first == second and len(first) == MAX_DEVICE_SERVICES
    # the cut falls the same way every time: all counts are equal, so the names that sort first are the ones kept
    assert first == sorted(f"tcp/{n}" for n in range(1, MAX_DEVICE_SERVICES + 50))[:MAX_DEVICE_SERVICES]


def test_a_normal_device_is_unchanged_and_nothing_is_reported_as_limited() -> None:
    rows = [conn(CLIENT, TARGET, 502, "SF", "m1", "modbus"), conn(CLIENT, "10.100.1.2", 53, "SF", "d1", "dns", "udp")]
    data = report(rows)
    assert devices(data)[CLIENT]["sent_services"] == ["dns", "modbus"]
    assert "report_limits" not in data["arch_insights"]["analysis_provenance"]


def test_the_report_for_a_big_scan_stays_small() -> None:
    import json

    rows = [conn(SCANNER, target, port, "S0", f"{target}-{port}") for target in ("10.50.1.10", "10.50.1.20", "10.50.1.51") for port in range(1, 20001)]
    data = report(rows)
    device_bytes = len(json.dumps([data["modules"][group] for group in ("ot_devices", "it_devices", "edge_devices")]))
    assert device_bytes < 50_000, device_bytes  # before, each of the four devices listed all 20,000 ports (about 1 MB)
    assert all(not device["incoming_services"] and not device["sent_services"] for device in devices(data).values())
