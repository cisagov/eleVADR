from __future__ import annotations

import time

from backend.adapters.detection_context_adapter import compile_detection_context_metadata
from backend.integration.detector_runtime import ensure_detector_package

# These keep each subnet as a dict and used to re-parse every subnet's text for every connection. With a Context of about
# 2,000 subnets, ot_protocol_exposure took 4.5 ms per connection (about 14 minutes for 186,000), http_user_agent_anomalies
# about 0.5 ms and large_outbound_http_uploads about 0.2 ms. Timings below are loose ceilings, not benchmarks.
MODULES = ("ot_protocol_exposure", "http_user_agent_anomalies", "large_outbound_http_uploads", "file_extraction_sensitive_types")


def _ip(i: int) -> str:
    return f"10.{(i >> 8) & 255}.{i & 255}.{1 + (i * 7) % 250}"


def _context(connections: int):
    ensure_detector_package()
    from elevadr_modules.models import AnalysisContext

    profile = {
        "schemaVersion": 3, "id": "scale", "name": "scale",
        "segments": [
            {"id": f"s{i}", "name": f"Observed {i}", "cidr": f"10.{(i >> 8) & 255}.{i & 255}.0/24",
             "role": "ot" if i % 40 == 0 else "unknown", "purdueLevel": "", "addressing": "unknown", "source": "zeek"}
            for i in range(2000)
        ],
        "assets": [], "infrastructure": [], "communicationPairs": [], "allowedHosts": [], "allowedSegmentPairs": [],
        "approvedExternalDestinations": [], "authorizedControlActions": [], "modulePolicies": {},
        "captureScope": {"internalIcsOnlyExpected": False, "dedicatedOtSensor": False, "ipv4OnlyExpected": False},
        "selectedModules": list(MODULES), "scan": {},
    }
    conns = [
        {"uid": f"C{i}", "timestamp": 1000.0 + i * 0.1, "source_ip": _ip(i % 40000), "destination_ip": _ip((i * 3) % 1500),
         "source_port": 40000 + i % 900, "destination_port": 502 if i % 2 else 80, "protocol": "tcp",
         "service": "modbus" if i % 2 else "http", "conn_state": "SF", "source_bytes": 500, "destination_bytes": 500,
         "source_packets": 3, "destination_packets": 3, "duration": 0.2}
        for i in range(connections)
    ]
    http = [
        {"uid": f"H{i}", "timestamp": 1000.0 + i * 0.1, "source_ip": _ip(i % 40000), "destination_ip": f"203.0.113.{i % 200}",
         "destination_port": 80, "method": "POST", "host": f"s{i % 50}.example", "uri": "/x", "user_agent": f"ua{i % 40}",
         "request_body_len": 5_000_000 + i}
        for i in range(connections)
    ]
    return AnalysisContext(connections=conns, http=http, metadata=compile_detection_context_metadata(profile))


def test_dict_subnet_detectors_stay_fast_with_a_large_context() -> None:
    from elevadr_modules.registry import MODULES as REGISTRY

    context = _context(4000)
    timings = {}
    for module_id in MODULES:
        started = time.perf_counter()
        REGISTRY[module_id].analyze(context)
        timings[module_id] = time.perf_counter() - started
    assert sum(timings.values()) < 5.0, timings  # about 40 s before the fix at this size


def test_cost_grows_with_connections_not_with_connections_times_subnets() -> None:
    from elevadr_modules.registry import MODULES as REGISTRY

    def run(connections: int) -> float:
        context = _context(connections)
        started = time.perf_counter()
        for module_id in MODULES:
            REGISTRY[module_id].analyze(context)
        return time.perf_counter() - started

    run(300)  # warm up
    small, large = max(run(1500), 0.01), run(6000)
    assert large / small < 10, f"4x the connections cost {large / small:.1f}x as much"
