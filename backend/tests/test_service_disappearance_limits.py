"""A scan must not look like an OT host losing and gaining thousands of services, and the detector must not keep every row."""

from __future__ import annotations

import tracemalloc

import pytest

from backend.integration.detector_runtime import ensure_detector_package

CONTEXT_TYPE, MODULES, _ = ensure_detector_package()
MODULE = MODULES["service_disappearance_replacement"]
from elevadr_modules.modules import service_disappearance_replacement as sdr  # noqa: E402

PLC, SCANNER, CLIENT = "10.50.1.10", "10.200.1.234", "10.200.1.20"


def row(t, port, state="SF", *, src=CLIENT, dst=PLC, service="-", proto="tcp", uid=None):
    return {"timestamp": t, "uid": uid or f"u{t}-{port}-{src}", "source_ip": src, "destination_ip": dst, "source_port": 40000, "destination_port": port,
            "protocol": proto, "service": service, "zeek_state": state}


def run(rows, **policy):
    policy.setdefault("ot_hosts", [PLC])
    return MODULE.analyze(CONTEXT_TYPE(connections=rows, metadata={"service_disappearance_replacement_policy": policy}))


# a host that serves 502 and 80 in the first five minutes, then 502 and 2404 afterwards: 80 is lost, 2404 appears
DRIFT = [row(float(i), 502 if i % 2 else 80) for i in range(10)] + [row(400.0 + i, 502 if i % 2 else 2404, uid=f"p{i}") for i in range(10)]


def test_a_real_replacement_is_found_with_the_same_content_as_before() -> None:
    (finding,) = run(DRIFT).findings
    assert finding.title == "OT service disappeared and was replaced" and finding.severity == "medium" and finding.devices == [PLC]
    assert finding.summary == f"{PLC} lost baseline service(s) tcp/80 and exposed new service(s) tcp/2404 after baseline."
    assert finding.services == ["tcp/2404", "tcp/502", "tcp/80"]
    assert finding.metadata["disappeared_services"] == ["tcp/80"] and finding.metadata["new_services"] == ["tcp/2404"] and finding.metadata["baseline_end"] == 300.0
    assert [flow["timestamp"] for flow in finding.flows] == [400.0 + i for i in range(10)] and finding.timestamps == [400.0 + i for i in range(10)]


def test_the_sample_flows_are_the_first_ten_after_the_baseline_in_file_order() -> None:
    rows = [row(float(i), 502 if i % 2 else 80) for i in range(10)]
    later = [row(900.0 - i, 502 if i % 2 else 2404, uid=f"p{i}") for i in range(14)]  # not in time order
    (finding,) = run(rows + later).findings
    assert [flow["uid"] for flow in finding.flows] == [f"p{i}" for i in range(10)]


def test_unanswered_probes_are_not_services_so_a_scan_is_not_a_replacement() -> None:
    scan_before = [row(1.0 + i * 0.01, 10000 + i, "S0", src=SCANNER) for i in range(3000)]
    scan_after = [row(500.0 + i * 0.01, 20000 + i, "S0", src=SCANNER) for i in range(3000)]
    quiet = [row(float(i), 502) for i in range(10)] + [row(400.0 + i, 502, uid=f"q{i}") for i in range(10)]
    result = run(quiet + scan_before + scan_after)
    assert result.findings == []
    assert result.evidence["skipped_unanswered_attempts"] == 6000


def test_a_host_seen_only_through_probes_has_no_baseline_to_compare_with() -> None:
    probes = [row(float(i), 100 + i, "REJ", src=SCANNER) for i in range(10)] + [row(500.0 + i, 5000 + i, "S0", src=SCANNER) for i in range(10)]
    assert run(probes).findings == []


@pytest.mark.parametrize("state, counted", [("S0", False), ("REJ", False), ("RSTOS0", False), ("SH", False), ("SF", True), ("OTH", True), ("", True)])
def test_only_clearly_unanswered_tcp_attempts_are_skipped(state, counted) -> None:
    base = [row(float(i), 502) for i in range(10)] + [row(400.0, 4444, state, uid="x")]
    assert (len(run(base).findings) == 1) is counted


def test_a_huge_replacement_is_reported_briefly_and_with_true_counts() -> None:
    """With the old behaviour switched back on, a scan lists thousands of names; the summary used to name them all (over 500 KB)."""
    before = [row(1.0 + i * 0.01, 10000 + i, "S0", src=SCANNER) for i in range(5000)] + [row(2.0 + i, 502) for i in range(5)]
    after = [row(500.0 + i * 0.01, 20000 + i, "S0", src=SCANNER) for i in range(5000)]
    (finding,) = run(before + after, ignore_unanswered_attempts=False).findings
    assert len(finding.summary) < 400 and "(5,001 in all)" in finding.summary and "(5,000 in all)" in finding.summary
    assert finding.metadata["disappeared_service_count"] == 5001 and finding.metadata["new_service_count"] == 5000  # port 502 is lost too
    assert len(finding.metadata["disappeared_services"]) == sdr.MAX_NAMES_IN_METADATA and len(finding.metadata["new_services"]) == sdr.MAX_NAMES_IN_METADATA
    assert len(finding.metadata["baseline_services"]) == sdr.MAX_NAMES_IN_METADATA and finding.metadata["baseline_service_count"] == 5001
    assert len(finding.services) == sdr.MAX_SERVICES_ON_FINDING and len(finding.flows) == 10


def test_no_rows_or_no_matching_hosts_gives_an_empty_result() -> None:
    assert run([]).findings == [] and run(DRIFT, ot_hosts=["10.9.9.9"]).findings == []


def test_it_does_not_keep_a_copy_of_every_row_it_reads() -> None:
    rows = DRIFT + [row(500.0 + i * 0.01, 20000 + i, "SF", src=SCANNER, uid=f"s{i}") for i in range(30_000)]
    tracemalloc.start()
    run(rows)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 15_000_000, peak  # the old version held every row plus a tuple around it
