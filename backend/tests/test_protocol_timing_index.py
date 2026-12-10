from __future__ import annotations

import random
import time
from types import SimpleNamespace

from backend.integration.detector_runtime import ensure_detector_package


def _timing():
    ensure_detector_package()
    from elevadr_modules.modules import _protocol_timing

    return _protocol_timing


def _reference_series(context, source, destination):
    """The lookup this replaced: rescan every protocol-log row for each pair asked about."""
    timing = _timing()
    items = []
    for log_name in timing.OT_PROTOCOL_LOGS:
        for row in context.log(log_name):
            src = str(row.get("source_ip") or row.get("id.orig_h") or "")
            dst = str(row.get("destination_ip") or row.get("id.resp_h") or "")
            if src != source or dst != destination:
                continue
            raw_ts = row.get("timestamp", row.get("ts"))
            try:
                ts = float(raw_ts)
            except (TypeError, ValueError):
                continue
            items.append((ts, row))
    return sorted(timing._dedupe_request_response_pairs(items), key=lambda item: item[0])


class _Context:
    def __init__(self, **logs):
        self._logs = logs
        self.metadata = {}

    def log(self, name):
        return self._logs.get(name, [])


def _random_context(rng: random.Random, rows: int) -> _Context:
    hosts = [f"10.0.{a}.{b}" for a in range(3) for b in range(1, 6)]
    logs = {name: [] for name in ("modbus", "dnp3", "s7comm", "enip", "cip")}
    for i in range(rows):
        row = {}
        src, dst = rng.choice(hosts), rng.choice(hosts[:6])
        if rng.random() < 0.5:
            row["source_ip"], row["destination_ip"] = src, dst
        else:
            row["id.orig_h"], row["id.resp_h"] = src, dst  # the alternate Zeek field names
        if rng.random() < 0.05:
            row["source_ip"] = ""  # falls back to id.orig_h, or to an empty string
        ts = rng.choice([rng.uniform(0, 1000), rng.uniform(0, 1000), "bad", None, "12.5"])
        row["timestamp" if rng.random() < 0.7 else "ts"] = ts
        if rng.random() < 0.5:  # request/response halves sharing a transaction id
            row.update(uid=f"U{rng.randrange(12)}", tid=rng.randrange(4), pdu_type=rng.choice(["REQ", "RESP", "req", "other"]))
        logs[rng.choice(list(logs))].append(row)
    return _Context(**logs)


def test_matches_the_scan_it_replaces_for_every_pair_on_random_logs() -> None:
    timing = _timing()
    rng = random.Random(20261206)
    checked = 0
    for _round in range(25):
        context = _random_context(rng, rng.choice([0, 1, 20, 300, 1500]))
        hosts = [f"10.0.{a}.{b}" for a in range(3) for b in range(1, 6)] + ["", "203.0.113.9"]
        for src in hosts:
            for dst in hosts[:8]:
                assert timing.protocol_poll_series(context, src, dst) == _reference_series(context, src, dst), (_round, src, dst)
                checked += 1
    assert checked == 25 * 17 * 8


def test_best_series_still_prefers_the_protocol_log_only_when_it_has_more_rows() -> None:
    timing = _timing()
    rows = [{"source_ip": "a", "destination_ip": "b", "timestamp": float(i)} for i in range(5)]
    context = _Context(modbus=rows)
    conn_few = [(1.0, {"x": 1})]
    conn_many = [(float(i), {"x": i}) for i in range(9)]
    assert timing.best_series(context, "a", "b", conn_few)[1] == "protocol_log"
    assert timing.best_series(context, "a", "b", conn_many)[1] == "connection"
    assert timing.best_series(context, "a", "zzz", conn_few)[1] == "connection"


def test_index_follows_changes_to_the_logs_and_is_per_context() -> None:
    timing = _timing()
    context = _Context(modbus=[{"source_ip": "a", "destination_ip": "b", "timestamp": 1.0}])
    other = _Context(modbus=[{"source_ip": "a", "destination_ip": "b", "timestamp": 9.0}, {"source_ip": "a", "destination_ip": "b", "timestamp": 10.0}])
    assert len(timing.protocol_poll_series(context, "a", "b")) == 1
    assert len(timing.protocol_poll_series(other, "a", "b")) == 2
    context._logs["modbus"].append({"source_ip": "a", "destination_ip": "b", "timestamp": 2.0})  # a log that grew
    assert len(timing.protocol_poll_series(context, "a", "b")) == 2


def test_does_not_rescan_the_protocol_logs_for_each_pair() -> None:
    """Rescanning for every series made 3,000 rows and 40,000 series take 8 s, and a large capture minutes."""
    timing = _timing()
    rows = [{"source_ip": f"10.0.0.{i % 50}", "destination_ip": "10.0.1.1", "timestamp": float(i)} for i in range(3000)]
    context = _Context(modbus=rows)
    started = time.perf_counter()
    for i in range(40000):
        timing.protocol_poll_series(context, f"10.9.{(i >> 8) & 255}.{i & 255}", "10.250.1.10")
    assert time.perf_counter() - started < 1.5
