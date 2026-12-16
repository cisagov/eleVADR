"""tcp_reset_abort_surge and arp_l2_reconnaissance rescanned the rest of a host's rows for every row (quadratic).

The reference copies of the previous implementations live in ``reference_modules``; results must be identical.
"""
from __future__ import annotations

import importlib.util
import random
import time
from pathlib import Path

from backend.integration.detector_runtime import ensure_detector_package

REFERENCE = Path(__file__).parent / "reference_modules"


def _load(name):
    spec = importlib.util.spec_from_file_location(f"ref_{name}", REFERENCE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _modules():
    ensure_detector_package()
    from elevadr_modules.modules.arp_l2_reconnaissance import ArpL2ReconnaissanceModule
    from elevadr_modules.modules.tcp_reset_abort_surge import TcpResetAbortSurgeModule

    return TcpResetAbortSurgeModule, ArpL2ReconnaissanceModule


def _context(**kwargs):
    from elevadr_modules.models import AnalysisContext

    return AnalysisContext(**kwargs)


# Fields added after the reference version was frozen (fan-out grouping); everything else must still match exactly.
_ADDED_METADATA = {"sources"}
_ADDED_METRICS = {"ungrouped_findings"}


def _digest(result):
    findings = [(f.title, f.summary, f.devices, f.services, f.timestamps, {k: v for k, v in f.metadata.items() if k not in _ADDED_METADATA}, f.flows) for f in result.findings]
    return findings, {k: v for k, v in result.metrics.items() if k not in _ADDED_METRICS}


def test_tcp_reset_matches_the_reference_on_random_traffic():
    new_cls, _ = _modules()
    old_cls = _load("tcp_reset_abort_surge_v1").TcpResetAbortSurgeModule
    for seed in range(40):
        rng = random.Random(seed)
        rows = [
            {"timestamp": round(rng.uniform(0, 400), rng.choice([0, 1, 3])), "source_ip": f"10.0.0.{rng.randint(1, 30)}", "destination_ip": f"10.1.0.{rng.randint(1, 4)}",
             "protocol": rng.choice(["tcp", "tcp", "tcp", "udp"]), "conn_state": rng.choice(["RSTO", "REJ", "SF", "S0", "RSTR", "SF"]), "service": rng.choice(["", "http"])}
            for _ in range(rng.randint(0, 250))
        ]
        rows.append({"timestamp": "bad", "destination_ip": "10.1.0.1", "protocol": "tcp", "conn_state": "REJ"})
        meta = {"tcp_reset_abort_policy": {"minimum_events": rng.choice([3, 5, 10]), "window_seconds": rng.choice([5, 30, 60]), "minimum_failure_ratio": rng.choice([0.3, 0.6])}}
        context = _context(connections=rows, metadata=meta)
        assert _digest(new_cls().analyze(context)) == _digest(old_cls().analyze(context)), seed


def test_arp_sweep_matches_the_reference_on_random_traffic():
    _, new_cls = _modules()
    old_cls = _load("arp_l2_reconnaissance_v1").ArpL2ReconnaissanceModule
    for seed in range(40):
        rng = random.Random(seed)
        rows = [
            {"timestamp": round(rng.uniform(0, 300), rng.choice([0, 2])), "sender_ip": f"10.0.0.{rng.randint(1, 4)}", "target_ip": f"10.0.1.{rng.randint(1, 60)}", "operation": "request"}
            for _ in range(rng.randint(0, 300))
        ]
        meta = {"arp_reconnaissance_policy": {"minimum_targets": rng.choice([3, 8, 20]), "window_seconds": rng.choice([5, 30, 60])}}
        context = _context(arp=rows, metadata=meta)
        assert _digest(new_cls().analyze(context)) == _digest(old_cls().analyze(context)), seed


def test_a_flood_at_one_destination_is_analyzed_in_seconds():
    new_cls, new_arp = _modules()
    rows = [{"timestamp": 1000 + i * 0.001, "source_ip": f"10.0.{(i // 250) % 250}.{i % 250 + 1}", "destination_ip": "10.9.9.9", "protocol": "tcp",
             "conn_state": "REJ" if i % 3 else "SF"} for i in range(300_000)]
    started = time.time()
    result = new_cls().analyze(_context(connections=rows))
    assert time.time() - started < 20
    assert len(result.findings) == 1
    arp_rows = [{"timestamp": 5 + i * 0.001, "sender_ip": "10.0.0.1", "target_ip": f"10.{(i // 60000) % 250}.{(i // 250) % 250}.{i % 250}", "operation": "request"} for i in range(200_000)]
    started = time.time()
    assert len(new_arp().analyze(_context(arp=arp_rows)).findings) == 1
    assert time.time() - started < 20
