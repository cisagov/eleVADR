from __future__ import annotations

from pathlib import Path

from backend.integration.detector_runtime import ensure_detector_package

FIXTURE = Path(__file__).resolve().parents[1] / "regression" / "fixtures" / "05_parser_edge_cases"


def test_dataset05_parser_diagnostics_and_detectors_complete() -> None:
    ensure_detector_package()
    from elevadr_modules.zeek.parser import load_zeek_directory
    from elevadr_modules.registry import MODULES

    context = load_zeek_directory(FIXTURE)
    diagnostics = context.metadata["zeek_parse_diagnostics"]

    assert len(context.connections) == 5
    assert diagnostics["conn"]["short_rows"] == 2
    assert diagnostics["conn"]["extra_value_rows"] == 1
    assert len(context.weird) == 4
    assert diagnostics["weird"]["skipped_rows"] == 2
    assert diagnostics["dns"]["parse_error"]
    assert context.dns == []

    assert len(MODULES["weird_protocol_violations"].analyze(context).findings) == 4
    assert len(MODULES["vlan_tag_mismatch_double_tag"].analyze(context).findings) == 3

    for module in MODULES.values():
        module.analyze(context)


def test_json_lines_parser_skips_malformed_and_non_object_rows(tmp_path: Path) -> None:
    ensure_detector_package()
    from elevadr_modules.zeek.parser import parse_zeek_log

    path = tmp_path / "weird.json"
    path.write_text(
        '{"ts":1,"name":"bad_checksum"}\nnot-json\n[1,2,3]\n{"ts":2,"name":"truncated_packet"}\n',
        encoding="utf-8",
    )
    rows = parse_zeek_log(path, "weird")
    assert [row["name"] for row in rows] == ["bad_checksum", "truncated_packet"]


def test_ldap_detector_recognises_stock_zeek_opcode_field() -> None:
    """Stock Zeek writes the LDAP operation to ldap.log as `opcode`, not `operation`."""
    ensure_detector_package()
    from elevadr_modules.modules.ldap_cleartext_anonymous_cross_segment import (
        BIND_OPERATION_FIELDS,
        _normalize_event,
    )

    assert "opcode" in BIND_OPERATION_FIELDS
    row = {"id.orig_h": "10.0.0.5", "id.resp_h": "10.0.1.9", "id.resp_p": 389, "opcode": "bind"}
    event = _normalize_event(row, "ldap", {}, [])
    assert event is not None
    assert event["is_bind"] is True
    assert event["operation"] == "bind"


def test_runtime_policy_loads_vlan_logging() -> None:
    policy = Path(__file__).resolve().parents[1] / "runtime" / "elevadr_runtime.zeek"
    assert "@load policy/protocols/conn/vlan-logging" in policy.read_text(encoding="utf-8")


def _ctx(**logs):
    ensure_detector_package()
    from elevadr_modules.models import AnalysisContext

    return AnalysisContext(**logs)


def test_module_48_reads_cip_log_service_detail() -> None:
    ensure_detector_package()
    from elevadr_modules.registry import MODULES

    row = {"ts": 1.0, "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.1.9", "id.resp_p": 44818, "cip_service": "Firmware_Update", "is_orig": True}
    resp = {**row, "ts": 2.0, "is_orig": False}
    result = MODULES["plc_program_logic_firmware_update"].analyze(_ctx(cip=[row, resp]))
    assert result.metrics["cip_log_rows"] == 2
    assert result.metrics["enip_program_firmware_events"] == 1  # response row is ignored
    assert "cip" in result.evidence["inspected_logs"]


def test_module_18_counts_cip_log_writes_and_skips_responses() -> None:
    ensure_detector_package()
    from elevadr_modules.registry import MODULES

    base = {"id.orig_h": "10.0.0.5", "id.resp_h": "10.0.1.9", "id.resp_p": 44818, "cip_service": "Set_Attribute_Single"}
    rows = [{**base, "ts": float(i), "is_orig": True} for i in range(10)]
    rows += [{**base, "ts": 20.0 + i, "is_orig": False} for i in range(10)]
    meta = {"engineering_control_burst_policy": {"engineering_hosts": ["10.0.0.5"]}}
    result = MODULES["engineering_workstation_control_burst"].analyze(_ctx(cip=rows, metadata=meta))
    assert result.metrics["write_events_evaluated"] == 10
    assert len(result.findings) == 1


def test_ldap_detector_derives_simple_and_anonymous_bind_from_zeek_opcode() -> None:
    ensure_detector_package()
    from elevadr_modules.modules.ldap_cleartext_anonymous_cross_segment import _normalize_event

    base = {"id.orig_h": "10.0.0.5", "id.resp_h": "10.0.1.9", "id.resp_p": 389}
    simple = _normalize_event({**base, "opcode": "bind simple", "object": "cn=svc,dc=x"}, "ldap", {}, [])
    assert simple["is_bind"] and simple["simple_bind"] and not simple["anonymous"]
    anon = _normalize_event({**base, "opcode": "bind simple", "object": "-"}, "ldap", {}, [])
    assert anon["simple_bind"] and anon["anonymous"]
    sasl = _normalize_event({**base, "opcode": "bind SASL", "object": "-"}, "ldap", {}, [])
    assert sasl["is_bind"] and not sasl["simple_bind"] and not sasl["anonymous"]


def test_tls_certificate_modules_require_both_ssl_and_x509() -> None:
    ensure_detector_package()
    from elevadr_modules.registry import MODULES

    for module_id in ("ot_management_certificate_risk", "tls_sni_certificate_reuse"):
        metadata = MODULES[module_id].metadata
        assert set(metadata.required_logs) == {"ssl", "x509"}
        assert not metadata.required_any_logs


def test_sample_reports_have_no_stale_smbv1_findings() -> None:
    import json

    sample = Path(__file__).resolve().parents[2] / "sample_data"
    for path in sample.glob("0*_*.json"):
        if path.name.endswith("_context.json"):
            continue
        text = path.read_text(encoding="utf-8")
        assert "SMBv1 crossing network-segment boundary" not in text
        report = json.loads(text)
        for finding in report["arch_insights"]["detector_findings"]:
            assert finding.get("metadata", {}).get("protocol_type") != "smbv1"


def test_module_26_decodes_stock_zeek_numeric_dnp3_iin() -> None:
    ensure_detector_package()
    from elevadr_modules.modules.ics_protocol_error_spike import _classify_error

    # 0x0004 = IIN2 "parameter error"; 0x4000 = IIN1 "device trouble"
    assert _classify_error("dnp3", {"iin": 4}) == (True, "iin=0x0004 (parameter error)")
    assert _classify_error("dnp3", {"iin": "16384"})[0] is True
    # class-1 events (0x0200), need-time (0x1000) and device restart (0x8000) are not errors
    assert _classify_error("dnp3", {"iin": 0x0200 | 0x1000 | 0x8000}) == (False, None)
    assert _classify_error("dnp3", {"iin": 0}) == (False, None)
    # textual IIN from enriched logs still works
    assert _classify_error("dnp3", {"iin": "device trouble"})[0] is True


def _name_resolution_rows() -> list[dict]:
    import json

    fixture = Path(__file__).resolve().parents[1] / "regression" / "fixtures" / "24_name_resolution_zeek_dns_rows.json"
    return json.loads(fixture.read_text(encoding="utf-8"))["rows"]


def test_module_35_attributes_nbtns_and_mdns_responders_from_real_zeek_rows() -> None:
    """Rows recorded from Zeek 9.0.2: NBT-NS replies carry no query/answers; mDNS replies go to 224.0.0.251."""
    ensure_detector_package()
    from elevadr_modules.modules import name_resolution_poisoning_signals as nr

    rows = _name_resolution_rows()
    policy = nr._policy({})
    events = nr._events(rows, policy)
    assert sum(1 for r in rows if r["id.resp_p"] == 137 and r["query"] is None) == 7   # reply rows that were dropped before the fix

    nbt = [e for e in events if e.protocol == "nbt_ns" and e.explicit_response]
    assert len(nbt) == 7                                   # six poisoner replies plus one legitimate reply
    assert {e.responder for e in nbt} == {"10.9.0.66", "10.9.0.20"}
    assert all(e.query for e in nbt)                       # name recovered from the transaction id
    assert {e.requester for e in nbt} == {"10.9.0.10", "10.9.0.11"}

    mdns = [e for e in events if e.protocol == "mdns" and e.explicit_response]
    assert len(mdns) == 6 and {e.responder for e in mdns} == {"10.9.0.66"}
    assert all(e.requester is None for e in mdns)          # multicast reply: requester is the whole group


def test_module_35_reports_nbtns_poisoning_signals_from_real_zeek_rows() -> None:
    ensure_detector_package()
    from elevadr_modules.models import AnalysisContext
    from elevadr_modules.registry import MODULES

    result = MODULES["llmnr_nbtns_mdns_poisoning_signals"].analyze(AnalysisContext(dns=_name_resolution_rows()))
    titles = {f.title for f in result.findings}
    assert "Multiple NBT-NS responders for 'fileshare'" in titles
    assert "Broad NBT-NS response activity from 10.9.0.66" in titles
    assert "Multiple LLMNR responders for 'fileshare'" in titles


def test_module_35_does_not_guess_when_a_reply_has_no_matching_query() -> None:
    ensure_detector_package()
    from elevadr_modules.modules import name_resolution_poisoning_signals as nr

    orphan = {"ts": 1.0, "id.orig_h": "10.9.0.10", "id.orig_p": 137, "id.resp_h": "10.9.0.66", "id.resp_p": 137,
              "trans_id": 7, "query": None, "rcode": 0, "rcode_name": "NOERROR", "answers": None}
    assert nr._events([orphan], nr._policy({})) == []
