from __future__ import annotations

import tempfile
import time
from types import SimpleNamespace

from backend.integration import context_discovery as cd
from backend.integration.context_discovery import build_context_discovery_from_zeek


def _flood(hosts: int, per_subnet: int = 5, extra: list[dict] | None = None) -> SimpleNamespace:
    rows = []
    for i in range(hosts):
        subnet, host = divmod(i, per_subnet)
        src = f"10.{(subnet >> 8) & 255}.{subnet & 255}.{host + 1}"
        rows.append({"id.orig_h": src, "id.resp_h": "10.250.1.10", "id.resp_p": 0, "proto": "icmp", "ts": 1.0 + i})
    return SimpleNamespace(connections=rows + (extra or []))


def _discover(context: SimpleNamespace) -> dict:
    return build_context_discovery_from_zeek(context, tempfile.mkdtemp(), source_filename="flood.pcap")


def test_many_hosts_across_many_subnets_finish_quickly() -> None:
    """Rebuilding the host list once per subnet made this quadratic: 4,000 hosts took 19 s and 20,000 took minutes."""
    start = time.perf_counter()
    result = _discover(_flood(8000))
    elapsed = time.perf_counter() - start
    assert len(result["segments"]) >= 1600
    assert elapsed < 5.0, f"discovery took {elapsed:.1f}s"


def test_result_is_limited_for_a_flood_and_says_so(monkeypatch) -> None:
    monkeypatch.setattr(cd, "MAX_DISCOVERY_ASSETS", 500)
    monkeypatch.setattr(cd, "MAX_DISCOVERY_SEGMENTS", 100)
    plc = {"id.orig_h": "192.168.9.9", "id.resp_h": "192.168.9.20", "id.resp_p": 502, "proto": "tcp", "service": "modbus", "ts": 1.0}
    result = _discover(_flood(3000, extra=[plc]))
    assert len(result["assets"]) == 500
    assert len(result["segments"]) == 100
    text = " ".join(result["warnings"])
    assert "hosts were observed" in text and "subnets were observed" in text
    assert "Detectors read the capture itself" in text
    # the OT device and its subnet survive the cut, ahead of thousands of plain hosts
    assert any(a["ip"] == "192.168.9.20" and a["role"] == "OT" for a in result["assets"])
    assert any(s["cidr"] == "192.168.9.0/24" and s["role"] == "ot" for s in result["segments"])
    assert result["recordsParsed"] == 3001  # counts reflect everything observed, not the cut list


def test_small_captures_are_not_limited() -> None:
    result = _discover(_flood(50))
    assert result["warnings"] == []
    assert len(result["assets"]) == 51  # 50 sources plus the one destination


def test_segment_evidence_is_still_computed_per_subnet() -> None:
    rows = [
        {"id.orig_h": "10.1.1.5", "id.resp_h": "10.1.1.20", "id.resp_p": 502, "proto": "tcp", "service": "modbus", "ts": 1.0},
        {"id.orig_h": "10.2.2.5", "id.resp_h": "10.2.2.6", "id.resp_p": 443, "proto": "tcp", "service": "ssl", "ts": 2.0},
    ]
    segments = {s["cidr"]: s for s in _discover(SimpleNamespace(connections=rows))["segments"]}
    assert segments["10.1.1.0/24"]["role"] == "ot" and "modbus" in segments["10.1.1.0/24"]["observedOtProtocols"]
    assert segments["10.2.2.0/24"]["role"] == "unknown" and segments["10.2.2.0/24"]["observedOtProtocols"] == []
