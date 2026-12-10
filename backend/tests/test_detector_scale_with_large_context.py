from __future__ import annotations

import time

from backend.adapters.detection_context_adapter import compile_detection_context_metadata
from backend.integration.detector_runtime import ensure_detector_package

# These six checked every connection endpoint against every subnet in the Context. With a Context holding about 2,000
# subnets (what a large capture produces) they took 1 to 3 seconds each per 5,000 connections, so a capture with
# hundreds of thousands of connections appeared to hang on "Running detector modules".
SUBNET_HEAVY_MODULES = (
    "control_system_enterprise_non_dmz",
    "ot_asset_gone_silent",
    "new_ot_conversation_pair",
    "internet_exposed_ics",
    "icmp_data_channel",
    "ot_outbound_internet_any_protocol",
)


def _ip(i: int) -> str:
    return f"10.{(i >> 8) & 255}.{i & 255}.{1 + (i * 7) % 250}"


def _context(subnets: int, connections: int):
    ensure_detector_package()
    from elevadr_modules.models import AnalysisContext

    profile = {
        "schemaVersion": 3, "id": "scale", "name": "scale",
        "segments": [
            {"id": f"s{i}", "name": f"Observed {i}", "cidr": f"10.{(i >> 8) & 255}.{i & 255}.0/24",
             "role": "ot" if i % 40 == 0 else "unknown", "purdueLevel": "", "addressing": "unknown", "source": "zeek"}
            for i in range(subnets)
        ],
        "assets": [
            {"id": f"a{i}", "ip": _ip(i), "macAddresses": [], "assetType": "Observed host", "role": "Unknown",
             "services": [], "ports": [], "source": "zeek"}
            for i in range(10000)
        ],
        "infrastructure": [], "communicationPairs": [], "allowedHosts": [], "allowedSegmentPairs": [],
        "approvedExternalDestinations": [], "authorizedControlActions": [], "modulePolicies": {},
        "captureScope": {"internalIcsOnlyExpected": False, "dedicatedOtSensor": False, "ipv4OnlyExpected": False},
        "selectedModules": list(SUBNET_HEAVY_MODULES), "scan": {},
    }
    rows = [
        {"uid": f"C{i}", "timestamp": 1000.0 + i * 0.2, "source_ip": _ip(i % 60000), "destination_ip": "10.250.1.10",
         "source_port": 8, "destination_port": 0, "protocol": "icmp", "service": "", "conn_state": "OTH",
         "source_bytes": 64, "destination_bytes": 0, "source_packets": 1, "destination_packets": 0, "duration": 0.0}
        for i in range(connections)
    ]
    return AnalysisContext(connections=rows, metadata=compile_detection_context_metadata(profile))


def test_subnet_heavy_detectors_stay_fast_with_a_large_context() -> None:
    from elevadr_modules.registry import MODULES

    context = _context(subnets=2000, connections=5000)
    started = time.perf_counter()
    for module_id in SUBNET_HEAVY_MODULES:
        MODULES[module_id].analyze(context)
    elapsed = time.perf_counter() - started
    assert elapsed < 4.0, f"six subnet-heavy detectors took {elapsed:.1f}s (about 12s before the shared subnet index)"


def test_cost_grows_with_connections_not_with_connections_times_subnets() -> None:
    from elevadr_modules.registry import MODULES

    def run(connections: int) -> float:
        context = _context(subnets=2000, connections=connections)
        started = time.perf_counter()
        for module_id in SUBNET_HEAVY_MODULES:
            MODULES[module_id].analyze(context)
        return time.perf_counter() - started

    run(500)  # warm up
    small, large = max(run(2000), 0.01), run(8000)
    assert large / small < 10, f"4x the connections cost {large / small:.1f}x as much"
