from __future__ import annotations

from backend.integration.detector_runtime import ensure_detector_package
from backend.integration.finding_correlation import correlate_serialized_results


def _f(title, devices, **extra):
    base = {"title": title, "devices": devices, "connection_pairs": [], "metadata": {}}
    base.update(extra)
    return base


def test_rogue_dhcp_server_finding_is_merged_into_unexpected_dhcp_server() -> None:
    rogue = {"module_id": "rogue_dhcp_static_ot", "metrics": {"dhcp_findings": 2}, "evidence": {"notes": []}, "findings": [
        _f("DHCP server activity from unexpected host", ["aa:bb", "10.0.0.30", "10.0.0.99"],
           connection_pairs=[{"source": "10.0.0.99", "destination": "10.0.0.30", "port": 67}],
           metadata={"finding_type": "unexpected_dhcp_server", "server_ip": "10.0.0.99", "event_count": 2}),
        _f("DHCP activity observed on static OT segment", ["aa:bb", "10.0.0.30", "10.0.0.99"],
           connection_pairs=[{"source": "10.0.0.99", "destination": "10.0.0.30", "port": 67}],
           metadata={"finding_type": "static_ot_dhcp"}),
    ]}
    unexpected = {"module_id": "unexpected_dhcp_server", "findings": [_f("Unexpected DHCP server response observed", ["10.0.0.99"])]}
    counters = correlate_serialized_results([rogue, unexpected])

    assert counters["duplicate_findings_merged"] == 1
    assert [f["title"] for f in rogue["findings"]] == ["DHCP activity observed on static OT segment"]
    assert rogue["metrics"]["dhcp_findings"] == 1
    survivor = unexpected["findings"][0]
    assert survivor["metadata"]["also_reported_by"][0]["module_id"] == "rogue_dhcp_static_ot"
    assert {"aa:bb", "10.0.0.30"} <= set(survivor["devices"])          # affected clients carried over
    # the remaining static-segment finding is related, not a duplicate: same group key
    assert survivor["metadata"]["event_group_key"] == rogue["findings"][0]["metadata"]["event_group_key"]


def test_rogue_dhcp_finding_is_kept_when_unexpected_dhcp_server_found_nothing() -> None:
    rogue = {"module_id": "rogue_dhcp_static_ot", "findings": [
        _f("DHCP server activity from unexpected host", ["10.0.0.99"], metadata={"finding_type": "unexpected_dhcp_server", "server_ip": "10.0.0.99"})]}
    unexpected = {"module_id": "unexpected_dhcp_server", "findings": []}
    assert correlate_serialized_results([rogue, unexpected])["duplicate_findings_merged"] == 0
    assert len(rogue["findings"]) == 1          # never lose the only detection


def test_related_findings_share_one_event_group_key() -> None:
    drift = {"module_id": "ntp_source_drift", "findings": [_f("a", ["10.0.0.5", "1.1.1.1"]), _f("b", ["10.0.0.5", "2.2.2.2"])]}
    multi = {"module_id": "ntp_internet_multi_dest_ot", "findings": [_f("c", ["10.0.0.5", "1.1.1.1", "2.2.2.2"])]}
    correlate_serialized_results([drift, multi])
    keys = {f["metadata"]["event_group_key"] for r in (drift, multi) for f in r["findings"]}
    assert len(keys) == 1
    assert multi["findings"][0]["metadata"]["event_group_size"] == 3
    assert multi["findings"][0]["metadata"]["event_group_modules"] == ["ntp_internet_multi_dest_ot", "ntp_source_drift"]


def test_unrelated_findings_get_different_keys() -> None:
    drift = {"module_id": "dns_source_drift", "findings": [_f("a", ["10.0.0.5", "8.8.8.8"]), _f("b", ["10.0.0.6", "9.9.9.9"])]}
    correlate_serialized_results([drift])
    keys = {f["metadata"]["event_group_key"] for f in drift["findings"]}
    assert len(keys) == 2


def test_gone_silent_mirrored_endpoint_findings_merge_into_one() -> None:
    ensure_detector_package()
    from elevadr_modules.models import AnalysisContext
    from elevadr_modules.registry import MODULES

    def conn(i, ts, src, dst):
        return {"uid": f"u{i}", "timestamp": float(ts), "source_ip": src, "destination_ip": dst, "destination_port": 502,
                "protocol": "tcp", "service": "modbus", "conn_state": "SF"}

    rows = [conn(i, i * 10, "10.1.0.20", "10.1.0.10") for i in range(60)]                  # pair polls for 600 s, then stops
    rows += [conn(1000 + i, i * 10, "10.1.0.30", "10.1.0.40") for i in range(180)]         # other pair keeps going to 1800 s
    meta = {"asset_inventory": [{"ip": ip, "role": "OT", "asset_type": "PLC"} for ip in ("10.1.0.10", "10.1.0.20", "10.1.0.30", "10.1.0.40")]}
    result = MODULES["ot_asset_gone_silent"].analyze(AnalysisContext(connections=rows, metadata=meta))
    silent_pair = [f for f in result.findings if "10.1.0.10" in f.devices or "10.1.0.20" in f.devices]
    assert len(silent_pair) == 1
    assert set(silent_pair[0].devices) == {"10.1.0.10", "10.1.0.20"}
    assert silent_pair[0].metadata["mirrored_finding_merged"] is True
    assert result.metrics["mirrored_findings_merged"] == 1
    assert result.metrics["ot_asset_gone_silent_findings"] == len(result.findings)
