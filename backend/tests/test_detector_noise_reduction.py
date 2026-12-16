"""One scan is one finding per source; scan probes are not protocol evidence; multicast lookups are not resolver drift."""

from __future__ import annotations

from backend.integration.detector_runtime import ensure_detector_package

ensure_detector_package()
from elevadr_modules.models import AnalysisContext  # noqa: E402
from elevadr_modules.modules.dns_source_drift import DnsSourceDriftModule  # noqa: E402
from elevadr_modules.modules.iccp_tase2_detected import IccpTase2DetectedModule  # noqa: E402
from elevadr_modules.modules.niagara_fox_detected import NiagaraFoxDetectedModule  # noqa: E402
from elevadr_modules.modules.port_host_scanning import PortHostScanningModule  # noqa: E402


def conn(src, dst, port, state="S0", ts=1000.0, service=""):
    return {"source_ip": src, "destination_ip": dst, "destination_port": port, "protocol": "tcp", "timestamp": ts, "zeek_state": state, "conn_state": state, "service": service, "uid": f"{src}{dst}{port}{ts}"}


def scan_rows(hosts=12, ports=40):
    rows, ts = [], 1000.0
    for h in range(hosts):
        for p in range(1, ports + 1):
            ts += 0.001
            rows.append(conn("10.1.10.140", f"10.2.1.{h + 10}", p, "REJ", ts))
    return rows


def test_a_scan_of_many_hosts_and_ports_is_reported_once_per_kind():
    result = PortHostScanningModule().analyze(AnalysisContext(connections=scan_rows()))
    titles = sorted(f.title for f in result.findings)
    assert titles == ["Rapid host sweep observed", "Rapid multi-port scan observed"]
    sweep = next(f for f in result.findings if "sweep" in f.title)
    scan = next(f for f in result.findings if "multi-port" in f.title)
    assert sweep.metadata["grouped_findings"] == 40 and sweep.metadata["distinct_hosts"] == 12 and len(sweep.ports) == 40
    assert scan.metadata["grouped_findings"] == 12 and scan.metadata["distinct_hosts"] == 12
    assert result.metrics["ungrouped_scan_findings"] == 52 and result.metrics["scan_findings"] == 2
    assert "10.1.10.140" in sweep.summary and sweep.severity == "high"


def test_a_single_scan_is_unchanged():
    rows = [conn("10.9.9.9", "10.2.1.11", p, "REJ", 1000 + p * 0.01) for p in range(1, 31)]
    result = PortHostScanningModule().analyze(AnalysisContext(connections=rows))
    assert [f.title for f in result.findings] == ["Rapid multi-port scan observed"]
    assert "grouped_findings" not in result.findings[0].metadata


def test_two_different_sources_stay_separate():
    rows = scan_rows(1, 30) + [conn("10.1.10.141", f"10.2.1.{h}", 502, "S0", 1000 + h * 0.01) for h in range(10, 25)]
    result = PortHostScanningModule().analyze(AnalysisContext(connections=rows))
    assert {f.metadata["source"] for f in result.findings} == {"10.1.10.140", "10.1.10.141"}


def test_iccp_and_fox_ignore_unanswered_probes_but_count_real_sessions():
    probes = [conn("10.1.10.140", "10.2.1.11", 102, "REJ"), conn("10.1.10.140", "10.2.1.12", 102, "S0")]
    assert IccpTase2DetectedModule().analyze(AnalysisContext(connections=probes)).findings == []
    assert IccpTase2DetectedModule().analyze(AnalysisContext(connections=probes + [conn("10.1.10.5", "10.2.1.11", 102, "SF")])).findings
    fox = [conn("10.1.10.140", "10.2.1.11", 1911, "S0"), conn("10.1.10.140", "10.2.1.12", 4911, "REJ")]
    assert NiagaraFoxDetectedModule().analyze(AnalysisContext(connections=fox)).findings == []
    assert NiagaraFoxDetectedModule().analyze(AnalysisContext(connections=fox + [conn("10.1.10.5", "10.2.1.11", 1911, "SF")])).findings


def test_multicast_name_lookups_are_not_resolver_drift():
    row = lambda client, server, ts: {"source_ip": client, "destination_ip": server, "timestamp": ts}  # noqa: E731
    dns = [row("10.1.10.101", "224.0.0.251", 1000), row("10.1.10.101", "224.0.0.252", 1001), row("10.1.10.101", "ff02::fb", 1002), row("10.1.10.101", "255.255.255.255", 1003)]
    meta = {"dns_source_drift_policy": {"trusted_resolvers": ["10.1.20.10"]}}
    assert DnsSourceDriftModule().analyze(AnalysisContext(dns=dns, metadata=meta)).findings == []
    real = dns + [row("10.1.10.101", "8.8.8.8", 1004)]
    found = DnsSourceDriftModule().analyze(AnalysisContext(dns=real, metadata=meta)).findings
    assert [f.devices[1] for f in found] == ["8.8.8.8"]


def test_controller_peer_change_groups_by_peer_and_ignores_probes():
    from elevadr_modules.modules.plc_rtu_peer_change import PlcRtuPeerChangeModule

    meta = {"asset_inventory": [{"ip": f"10.2.1.{n}", "asset_type": "PLC", "role": "plc", "name": f"plc{n}"} for n in range(11, 21)]}
    rows = [conn("10.2.3.10", "10.2.1.11", 502, "SF", 1000.0)]  # baseline
    rows += [conn("10.1.10.140", f"10.2.1.{n}", 502, "SF", 2000.0 + n) for n in range(11, 21)]  # a new peer reaching 10 controllers
    rows += [conn("10.1.10.141", f"10.2.1.{n}", 502, "REJ", 2000.0 + n) for n in range(11, 21)]  # only probes
    findings = PlcRtuPeerChangeModule().analyze(AnalysisContext(connections=rows, metadata=meta)).findings
    assert len(findings) == 1 and "10 controllers" in findings[0].summary and findings[0].metadata["peer"] == "10.1.10.140"


def test_new_pair_findings_from_one_fan_out_source_are_merged():
    from elevadr_modules.modules.new_ot_conversation_pair import NewOtConversationPairModule

    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT"}], "ot_comm_matrix_policy": {"baseline_seconds": 100, "min_post_baseline_occurrences": 1}}
    rows = [conn("10.2.3.10", "10.2.1.11", 502, "SF", 1000.0), conn("10.2.3.10", "10.2.1.11", 502, "SF", 1300.0)]
    rows += [conn("10.1.10.140", f"10.2.1.{n}", 502, "SF", 1200.0 + n) for n in range(11, 21)] + [conn("10.1.10.5", "10.2.1.11", 502, "SF", 1250.0)]
    result = NewOtConversationPairModule().analyze(AnalysisContext(connections=rows, metadata=meta))
    titles = [f.title for f in result.findings]
    assert any("10.1.10.140 -> 10 hosts" in t for t in titles) and any("10.1.10.5 -> 10.2.1.11" in t for t in titles) and len(titles) == 2


def _matrix(extra_policy=None):
    from elevadr_modules.modules.new_ot_conversation_pair import NewOtConversationPairModule

    policy = {"baseline_seconds": 100, "min_post_baseline_occurrences": 1, **(extra_policy or {})}
    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT"}], "ot_comm_matrix_policy": policy}
    rows = [conn("10.2.3.10", "10.2.1.11", 502, "SF", 1000.0), conn("10.2.3.10", "10.2.1.11", 502, "SF", 1300.0)]
    rows += [conn(f"10.2.1.{n}", "10.2.3.5", 53, "SF", 1200.0 + n) for n in range(11, 19)]
    return NewOtConversationPairModule().analyze(AnalysisContext(connections=rows, metadata=meta))


def test_many_sources_reaching_one_new_destination_are_one_finding():
    result = _matrix()
    assert len(result.findings) == 1 and "8 hosts -> 10.2.3.5" in result.findings[0].title


def test_declared_infrastructure_on_its_own_port_is_not_a_new_conversation():
    result = _matrix({"trusted_service_hosts": [{"host": "10.2.3.5", "services": ["dns"], "ports": [53]}]})
    assert result.findings == [] and result.metrics["skipped_trusted_infrastructure"] == 8
    other_port = _matrix({"trusted_service_hosts": [{"host": "10.2.3.5", "services": ["ntp"], "ports": [123]}]})
    assert len(other_port.findings) == 1


def test_reset_surge_from_one_source_against_many_destinations_is_one_finding():
    from elevadr_modules.modules.tcp_reset_abort_surge import TcpResetAbortSurgeModule

    rows = [conn("10.1.10.140", f"10.2.1.{h}", p, "REJ", 1000.0 + p * 0.01) for h in range(11, 19) for p in range(1, 15)]
    findings = TcpResetAbortSurgeModule().analyze(AnalysisContext(connections=rows)).findings
    assert len(findings) == 1 and findings[0].metadata["source"] == "10.1.10.140" and len(findings[0].metadata["destinations"]) == 8
    few = [conn("10.1.10.141", f"10.2.1.{h}", p, "REJ", 1000.0 + p * 0.01) for h in range(11, 13) for p in range(1, 15)]
    assert len(TcpResetAbortSurgeModule().analyze(AnalysisContext(connections=few)).findings) == 2


def test_polling_cadence_ignores_series_with_no_ot_endpoint_but_keeps_ot_ones():
    from elevadr_modules.modules.polling_cadence_disruption import PollingCadenceDisruptionModule

    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT"}], "polling_cadence_disruption_policy": {"baseline_seconds": 100, "minimum_baseline_observations": 5}}
    def series(src, dst):
        return [conn(src, dst, 502, "SF", 1000.0 + 10 * n) for n in range(10)] + [conn(src, dst, 502, "SF", 1100.0 + 40 * n) for n in range(1, 6)]
    rows = series("10.1.10.5", "10.1.20.14") + series("10.1.10.5", "10.2.1.11")
    result = PollingCadenceDisruptionModule().analyze(AnalysisContext(connections=rows, metadata=meta))
    assert [f.devices for f in result.findings] == [["10.1.10.5", "10.2.1.11"]] and result.metrics["skipped_non_ot_series"] == 1


def test_one_enterprise_host_reaching_many_assets_and_a_service_on_many_hosts_are_grouped():
    from elevadr_modules.modules.control_system_enterprise_non_dmz import ControlSystemEnterpriseNonDmzModule
    from elevadr_modules.modules.new_service_emergence_ot import NewServiceEmergenceOtModule

    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT", "purdue_level": "Level 1"}, {"cidr": "10.1.20.0/24", "role": "enterprise", "name": "Servers"}]}
    rows = [conn(f"10.2.1.{n}", "10.1.20.14", 514, "SF", 1000.0 + n, "syslog") for n in range(11, 19)]
    result = ControlSystemEnterpriseNonDmzModule().analyze(AnalysisContext(connections=rows, metadata=meta))
    assert len(result.findings) == 1 and "8 control-system assets" in result.findings[0].title

    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT"}], "service_baseline_policy": {"baseline_seconds": 100, "min_post_baseline_occurrences": 1}}
    rows = [conn("10.2.3.10", f"10.2.1.{n}", 502, "SF", 1000.0 + n, "modbus") for n in range(11, 19)]
    rows += [conn("10.2.3.30", f"10.2.1.{n}", 80, "SF", 1300.0 + n, "http") for n in range(11, 19)]
    result = NewServiceEmergenceOtModule().analyze(AnalysisContext(connections=rows, metadata=meta))
    assert any("8 OT hosts" in f.title for f in result.findings) and len(result.findings) == 1


def test_irc_pptp_and_high_risk_port_ignore_unanswered_probes():
    from elevadr_modules.modules.deprecated_vpn_protocol import DeprecatedVpnProtocolModule
    from elevadr_modules.modules.irc_traffic_detected import IrcTrafficDetectedModule
    from elevadr_modules.modules.unexpected_high_risk_port import UnexpectedHighRiskPortModule

    probes = [conn("10.1.10.140", "10.2.1.11", p, "REJ", 1000.0 + p) for p in (6667, 1723, 4444, 23)]
    answered = [conn("10.1.10.5", "10.2.1.11", p, "SF", 2000.0 + p) for p in (6667, 1723)]
    assert IrcTrafficDetectedModule().analyze(AnalysisContext(connections=probes)).findings == []
    assert IrcTrafficDetectedModule().analyze(AnalysisContext(connections=probes + answered)).findings
    assert DeprecatedVpnProtocolModule().analyze(AnalysisContext(connections=probes)).findings == []
    assert DeprecatedVpnProtocolModule().analyze(AnalysisContext(connections=probes + answered)).findings
    assert UnexpectedHighRiskPortModule().analyze(AnalysisContext(connections=probes)).findings == []


def test_many_new_services_on_one_host_become_one_finding():
    from elevadr_modules.modules.new_service_emergence_ot import NewServiceEmergenceOtModule

    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT"}], "service_baseline_policy": {"baseline_seconds": 100, "min_post_baseline_occurrences": 1}}
    rows = [conn("10.2.3.10", "10.2.1.11", 502, "SF", 1000.0, "modbus")]
    rows += [conn("10.1.10.140", "10.2.1.11", p, "SF", 1300.0 + p, "") for p in (21, 22, 80, 443, 3389)]
    findings = NewServiceEmergenceOtModule().analyze(AnalysisContext(connections=rows, metadata=meta)).findings
    assert len(findings) == 1 and "new services observed on OT host: 10.2.1.11" in findings[0].title


def test_per_host_service_grouping_can_be_switched_off():
    from elevadr_modules.modules.new_service_emergence_ot import NewServiceEmergenceOtModule

    meta = {"segments": [{"cidr": "10.2.1.0/24", "role": "ot", "name": "OT"}], "service_baseline_policy": {"baseline_seconds": 100, "min_post_baseline_occurrences": 1, "group_services_per_host": False}}
    rows = [conn("10.2.3.10", "10.2.1.11", 502, "SF", 1000.0, "modbus")] + [conn("10.1.10.140", "10.2.1.11", p, "SF", 1300.0 + p, "") for p in (21, 22, 80, 443, 3389)]
    assert len(NewServiceEmergenceOtModule().analyze(AnalysisContext(connections=rows, metadata=meta)).findings) == 5


def _arp(ip, mac, ts):
    return {"sender_ip": ip, "sender_mac": mac, "timestamp": ts}


def test_arp_identity_change_is_found_late_in_a_long_capture():
    from elevadr_modules.modules.arp_ip_mac_identity_change import ArpIpMacIdentityChangeModule

    real, fake = "00:1b:d4:00:a0:00", "00:1f:29:00:11:9d"
    rows = [_arp("10.1.10.1", real, 100.0), _arp("10.1.10.1", real, 3000.0), _arp("10.1.10.1", fake, 3060.0), _arp("10.1.10.1", real, 3100.0)]
    findings = ArpIpMacIdentityChangeModule().analyze(AnalysisContext(arp=rows)).findings
    assert len(findings) == 1 and findings[0].metadata["mac_changes_within_window"] >= 1 and sorted(findings[0].metadata["observed_macs"]) == sorted([real, fake])


def test_arp_a_slow_legitimate_change_is_not_flagged_and_nor_is_a_single_mac():
    from elevadr_modules.modules.arp_ip_mac_identity_change import ArpIpMacIdentityChangeModule

    slow = [_arp("10.1.10.7", "aa:aa:aa:00:00:01", 100.0), _arp("10.1.10.7", "aa:aa:aa:00:00:02", 5000.0)]  # a replaced NIC, hours apart
    single = [_arp("10.1.10.8", "aa:aa:aa:00:00:03", 100.0 + n * 400) for n in range(8)]
    assert ArpIpMacIdentityChangeModule().analyze(AnalysisContext(arp=slow + single)).findings == []


def test_connection_level_brute_force_from_one_source_is_one_finding_but_app_level_stays_separate():
    from elevadr_modules.modules.brute_force_authentication import BruteForceAuthenticationModule

    rows = [conn("10.1.10.140", f"10.2.1.{h}", 22, "REJ", 1000.0 + n * 0.1, "") for h in range(11, 17) for n in range(15)]
    findings = BruteForceAuthenticationModule().analyze(AnalysisContext(connections=rows)).findings
    assert len(findings) == 1 and "against 6 hosts" in findings[0].title and findings[0].severity == "low"
    two = [conn("10.1.10.141", f"10.2.1.{h}", 22, "REJ", 1000.0 + n * 0.1, "") for h in range(11, 13) for n in range(15)]
    assert len(BruteForceAuthenticationModule().analyze(AnalysisContext(connections=two)).findings) == 2


def test_many_low_severity_weird_types_in_one_category_are_one_finding():
    from elevadr_modules.modules.weird_protocol_violations import WeirdProtocolViolationsModule

    names = ["SYN_seq_jump", "SYN_after_close", "SYN_after_reset", "data_after_reset", "above_hole_data_without_any_acks", "TCP_ack_underflow_or_misorder"]
    weird = [{"name": n, "timestamp": 1000.0 + i, "source_ip": "10.1.10.5", "destination_ip": "10.2.1.11"} for i, n in enumerate(names)]
    result = WeirdProtocolViolationsModule().analyze(AnalysisContext(weird=weird))
    assert result.metrics["ungrouped_findings"] == 6
    assert len(result.findings) == 1 and sum(int(f.metadata["event_count"]) for f in result.findings) == 6
