"""A scan must not become one 'new service' finding per probed port, and the detector must not keep every row it reads."""

from __future__ import annotations

import tracemalloc

import pytest

from backend.integration.detector_runtime import ensure_detector_package
from backend.integration.report_builder import MAX_FINDING_LIST_ITEMS, build_elevadr_report

CONTEXT_TYPE, MODULES, _ = ensure_detector_package()
MODULE = MODULES["new_service_emergence_ot"]
from elevadr_modules.modules import new_service_emergence_ot as nse  # noqa: E402

OT = [{"cidr": "10.50.1.0/24", "name": "Plant", "role": "ot"}]
PLC, SCANNER, CLIENT = "10.50.1.10", "10.200.1.234", "10.200.1.20"
BASELINE = 300.0


def row(t, port, state="SF", *, src=CLIENT, dst=PLC, proto="tcp", service="-", uid=None):
    return {"timestamp": t, "uid": uid or f"u{t}-{port}-{src}", "source_ip": src, "destination_ip": dst, "source_port": 40000, "destination_port": port,
            "protocol": proto, "service": service, "zeek_state": state}


def run(rows, policy=None):
    metadata = {"segments": OT}
    # These tests are about the per-host cap on individual findings, so the later "merge one host's services" step is off here.
    metadata["service_baseline_policy"] = {"group_services_per_host": False, **(policy or {})}
    return MODULE.analyze(CONTEXT_TYPE(connections=rows, metadata=metadata))


def titles(result):
    return [finding.title for finding in result.findings]


def scan(count, state="S0", start=1000.0, **extra):
    return [row(start + index * 0.01, 10000 + index, state, src=SCANNER, **extra) for index in range(count)]


BASE = [row(0.0, 502, service="modbus"), row(BASELINE + 700.0, 502, service="modbus")]  # baseline traffic, and a late packet to extend the capture


def test_unanswered_probes_are_not_new_services() -> None:
    result = run(BASE + scan(3000))
    assert result.findings == [] and result.metrics["new_services"] == 0
    assert result.evidence["skipped_unanswered_attempts"] == 3000


@pytest.mark.parametrize("state, counted", [("S0", False), ("REJ", False), ("RSTOS0", False), ("SH", False), ("SF", True), ("OTH", True), ("S1", True), ("RSTO", True), ("", True)])
def test_only_clearly_unanswered_tcp_attempts_are_ignored(state, counted) -> None:
    result = run(BASE + [row(1000.0, 4444, state, src=SCANNER)])
    assert (len(result.findings) == 1) is counted, "a flow of unclear outcome, such as one picked up mid-stream, is still reported"


def test_udp_with_a_no_reply_state_is_still_counted() -> None:
    result = run(BASE + [row(1000.0, 161, "S0", src=SCANNER, proto="udp")])
    assert len(result.findings) == 1 and "udp:161" in result.findings[0].title


def test_the_old_behaviour_can_be_switched_back_on() -> None:
    result = run(BASE + scan(20), policy={"ignore_unanswered_attempts": False})
    assert len(result.findings) == 20 and result.metrics["new_services"] == 20


def test_a_real_new_service_is_still_reported_in_full() -> None:
    rows = BASE + [row(1000.0 + i, 8080, "SF", src=f"10.200.1.{i + 1}", uid=f"w{i}") for i in range(15)]
    (finding,) = run(rows).findings
    assert finding.title == f"New service observed on OT host: {PLC} (tcp:8080)"
    assert finding.metadata["post_baseline_occurrences"] == 15
    assert [flow["timestamp"] for flow in finding.flows] == [1000.0 + i for i in range(10)], "the earliest ten, in time order"
    assert finding.metadata["evidence_truncated"] is True and finding.metadata["first_seen_timestamp"] == 1000.0
    assert finding.devices[0] == PLC and finding.devices[1:] == sorted(f"10.200.1.{i + 1}" for i in range(15))[:25]
    assert finding.ports == [8080] and finding.confidence == "medium"
    assert finding.metadata["baseline_services"] == ["modbus/tcp:502"]


def test_a_host_with_very_many_new_services_gets_a_summary_after_the_first_fifty() -> None:
    cap = nse.MAX_NEW_SERVICE_FINDINGS_PER_HOST
    result = run(BASE + scan(cap + 130, state="SF"))
    individual = [f for f in result.findings if "summary" not in f.tags]
    summary = [f for f in result.findings if "summary" in f.tags]
    assert len(individual) == cap and len(summary) == 1
    assert result.metrics["new_services"] == cap + 130, "the count still covers every new service"
    meta = summary[0].metadata
    assert meta["new_services_total"] == cap + 130 and meta["new_services_in_this_summary"] == 130 and meta["new_services_reported_individually"] == cap
    assert summary[0].title == f"130 more new services observed on OT host: {PLC}"
    assert len(meta["service_identity_sample"]) == 50 and meta["ports_total"] == 130 and len(summary[0].ports) == 130
    assert len(summary[0].flows) == 10 and summary[0].severity == "medium"


def test_each_host_has_its_own_allowance() -> None:
    rows = BASE + scan(70, state="SF") + scan(70, state="SF", dst="10.50.1.11")
    summaries = [f for f in run(rows).findings if "summary" in f.tags]
    assert sorted(f.metadata["ot_host"] for f in summaries) == [PLC, "10.50.1.11"]


def test_a_findings_baseline_list_is_capped_but_its_count_is_exact() -> None:
    cap = nse.MAX_BASELINE_SERVICES_LISTED
    baseline = [row(float(i), 20000 + i, "SF", uid=f"b{i}") for i in range(cap + 60)]
    rows = baseline + [row(BASELINE + 100.0, 9999, "SF"), row(BASELINE + 700.0, 20000, "SF")]
    (finding,) = run(rows).findings
    assert finding.metadata["baseline_service_count"] == cap + 60
    assert len(finding.metadata["baseline_services"]) == cap and finding.metadata["baseline_services_truncated"] is True


def test_no_ot_segment_or_no_rows_gives_the_same_empty_results_as_before() -> None:
    assert run([]).findings == []
    assert MODULE.analyze(CONTEXT_TYPE(connections=BASE, metadata={"segments": []})).findings == []


def peak_memory(rows) -> float:
    tracemalloc.start()
    run(rows)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / 1e6


def test_a_big_scan_costs_the_detector_almost_no_memory() -> None:
    """A 100,000-connection scan used to make the detector hold every row (about 280 MB for rows like these, far more for real ones)."""
    assert peak_memory(BASE + scan(100_000, state="S0")) < 10


def test_services_that_really_answer_are_held_compactly() -> None:
    """Measured on the same data: 57 MB before, about 20 MB now, for 20,000 distinct new services."""
    assert peak_memory(BASE + scan(20_000, state="SF")) < 40


# ---- the report keeps findings' lists to a size a reader (and a browser) can use ---------------------------------------
PROFILE = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}


def report_with(finding):
    from types import SimpleNamespace

    return build_elevadr_report(source_filename="x.pcap", profile=PROFILE, context=SimpleNamespace(connections=[]), module_results=[{"module_id": "m", "findings": [finding]}])


def big_finding():
    return {"title": "t", "severity": "medium", "summary": "s", "confidence": "high", "detection_basis": "port", "devices": [f"10.0.{i // 250}.{i % 250}" for i in range(900)],
            "services": [f"tcp/{n}" for n in range(1, 40001)], "ports": list(range(1, 40001)), "tags": ["a"], "metadata": {"keep": "me"}}


def test_a_finding_that_lists_every_port_it_saw_is_cut_and_says_how_many_there_were() -> None:
    report = report_with(big_finding())
    (finding,) = report["arch_insights"]["detector_findings"]
    assert len(finding["services"]) == MAX_FINDING_LIST_ITEMS["services"] and finding["services"][0] == "tcp/1"
    assert len(finding["ports"]) == MAX_FINDING_LIST_ITEMS["ports"] and len(finding["devices"]) == MAX_FINDING_LIST_ITEMS["devices"]
    assert finding["metadata"]["truncated_lists"] == {"services": 40000, "ports": 40000, "devices": 900}
    assert finding["metadata"]["keep"] == "me" and finding["tags"] == ["a"]
    assert report["arch_insights"]["detector_results"][0]["findings"][0]["services"] == finding["services"], "the copy inside the module result is cut too"


def test_it_no_longer_makes_tens_of_thousands_of_service_exposure_entries() -> None:
    report = report_with(big_finding())
    risk = report["modules"]["service_risk_breakdown_panel"]["risk_category_services"]
    assert sum(len(names) for names in risk.values()) == MAX_FINDING_LIST_ITEMS["services"]


def test_a_normal_finding_is_untouched() -> None:
    finding = {"title": "t", "severity": "low", "summary": "s", "confidence": "low", "detection_basis": "port", "devices": ["10.0.0.1"], "services": ["modbus"], "ports": [502]}
    out = report_with(dict(finding))["arch_insights"]["detector_findings"][0]
    assert out["services"] == ["modbus"] and out["ports"] == [502] and "truncated_lists" not in (out.get("metadata") or {})
