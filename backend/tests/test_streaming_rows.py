"""Large Zeek logs are parsed as a stream and held on disk, and the results do not change."""

from __future__ import annotations

import json
import os
import threading
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.integration import report_builder
from backend.integration.report_builder import build_elevadr_report
from elevadr_modules.zeek import parser
from elevadr_modules.zeek.parser import _parse_zeek_log_with_diagnostics, load_zeek_directory, parse_zeek_log
from elevadr_modules.zeek.rowstore import RowStore, resident_rows_limit

CONN_FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service conn_state history orig_bytes resp_bytes".split()


def write_conn(path: Path, count: int, *, short_rows: int = 0) -> None:
    lines = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#fields\t" + "\t".join(CONN_FIELDS)]
    states = ["SF", "S0", "OTH", "REJ"]
    for i in range(count):
        port = (53, 80, 102, 502, 44818)[i % 5]
        row = [f"{1000.0 + i * 0.5:.6f}", f"C{i}", f"10.0.{i % 7}.{i % 200 + 1}", str(40000 + i % 20000), f"10.9.{i % 3}.{i % 50 + 1}", str(port),
               "udp" if port == 53 else "tcp", "dns" if port == 53 else "-", states[i % 4], "ShADadfF" if i % 4 == 0 else "S", str(i % 900) if i % 4 == 0 else "-", str(i % 7000) if i % 4 == 0 else "-"]
        lines.append("\t".join(row))
    for _ in range(short_rows):
        lines.append("1.0\tSHORT")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---- the store ---------------------------------------------------------------------------------------------------
ROWS = [{"id": i, "name": f"h{i % 9}", "none": None, "flag": i % 2 == 0, "nested": [i, {"k": i}], "ratio": i / 7} for i in range(1000)]


def test_a_small_log_stays_in_memory_as_a_plain_list() -> None:
    store = RowStore(ROWS[:100], resident_rows=500)
    assert store.on_disk_rows == 0 and store.spool_path() is None
    assert list(store) == ROWS[:100]


def test_a_large_log_moves_to_disk_and_reads_back_identically() -> None:
    store = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    assert store.on_disk_rows > 800 and store.spool_path() is not None and store.spool_path().exists()
    assert len(store) == 1000 and bool(store)
    assert list(store) == ROWS
    assert store == ROWS and store == tuple(ROWS) and store != ROWS[:-1]
    store.close()


def test_it_behaves_like_a_list_for_indexing_slicing_and_repeat_passes() -> None:
    store = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    assert [store[0], store[63], store[64], store[999], store[-1], store[-1000]] == [ROWS[0], ROWS[63], ROWS[64], ROWS[999], ROWS[-1], ROWS[-1000]]
    assert store[10:14] == ROWS[10:14] and store[::250] == ROWS[::250] and store[5:2] == []
    with pytest.raises(IndexError):
        store[1000]
    with pytest.raises(IndexError):
        store[-1001]
    assert [row["id"] for row in store] == [row["id"] for row in store] == list(range(1000))  # every pass sees all rows
    assert sum(1 for _ in store) == sum(1 for _ in store) == 1000
    store.close()


def test_two_loops_can_run_over_the_same_store_at_once() -> None:
    store = RowStore(ROWS[:300], resident_rows=50, chunk_rows=40)
    pairs = sum(1 for a in store for b in store if a["id"] == b["id"])
    assert pairs == 300
    store.close()


def test_reading_from_several_threads_is_safe() -> None:
    store = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    results: list[int] = []

    def read() -> None:
        results.append(sum(store[i]["id"] for i in range(0, 1000, 7)) + sum(r["id"] for r in store))

    threads = [threading.Thread(target=read) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(set(results)) == 1 and len(results) == 6
    store.close()


def test_the_temporary_file_is_removed_on_close_and_when_the_store_is_dropped() -> None:
    store = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    path = store.spool_path()
    assert path is not None and path.exists()
    store.close()
    assert not path.exists() and not path.parent.exists() and len(store) == 0
    other = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    other_path = other.spool_path()
    del other
    import gc

    gc.collect()
    assert other_path is not None and not other_path.exists()


@pytest.mark.skipif(os.name == "nt", reason="Windows does not report POSIX permission bits; its temp folder is per-user")
def test_the_spool_directory_is_private_to_the_user() -> None:
    store = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    assert (store.spool_path().parent.stat().st_mode & 0o077) == 0
    store.close()


def test_an_empty_store_is_falsy_and_iterates_nothing() -> None:
    store = RowStore()
    assert not store and len(store) == 0 and list(store) == [] and store == []


def test_a_truncated_spool_file_is_reported_not_silently_shortened() -> None:
    store = RowStore(ROWS, resident_rows=100, chunk_rows=64)
    store.spool_path().write_bytes(b"")
    with pytest.raises(OSError):
        list(store)
    store.close()


def test_the_resident_limit_can_be_set_from_the_environment(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "123")
    assert resident_rows_limit() == 123
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "garbage")
    assert resident_rows_limit() == 50_000
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "0")
    assert resident_rows_limit() == 50_000


# ---- the parser ------------------------------------------------------------------------------------------------
def test_parsing_gives_the_same_rows_whether_or_not_they_spill(tmp_path: Path, monkeypatch) -> None:
    write_conn(tmp_path / "conn.log", 3000, short_rows=3)
    expected = parse_zeek_log(tmp_path / "conn.log", "conn")
    in_memory = load_zeek_directory(tmp_path)
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "200")
    spilled = load_zeek_directory(tmp_path)
    assert isinstance(spilled.connections, RowStore) and spilled.connections.on_disk_rows > 2000
    assert in_memory.connections == expected and spilled.connections == expected and len(expected) == 3003
    assert spilled.metadata["zeek_parse_diagnostics"]["conn"] == in_memory.metadata["zeek_parse_diagnostics"]["conn"]
    assert spilled.metadata["zeek_parse_diagnostics"]["conn"]["short_rows"] == 3
    assert spilled.metadata["zeek_parse_warning_count"] == in_memory.metadata["zeek_parse_warning_count"]


def test_json_lines_logs_stream_too_and_keep_their_skip_counts(tmp_path: Path, monkeypatch) -> None:
    lines = [json.dumps({"ts": 1.0 + i, "uid": f"H{i}", "id.orig_h": "10.0.0.1", "id.orig_p": 4000 + i, "id.resp_h": "10.0.0.2", "id.resp_p": 80,
                         "user_agent": None, "tags": ["a", "b"], "ok": True}) for i in range(900)]
    lines[10:10] = ["not json", "[1,2]", ""]
    (tmp_path / "http.json").write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "100")
    context = load_zeek_directory(tmp_path)
    assert len(context.http) == 900 and isinstance(context.http, RowStore) and context.http.on_disk_rows > 0
    assert context.http[10]["tags"] == ["a", "b"] and context.http[10]["user_agent"] is None and context.http[10]["ok"] is True
    diagnostic = context.metadata["zeek_parse_diagnostics"]["http"]
    assert diagnostic["skipped_rows"] == 2 and diagnostic["rows"] == 900 and diagnostic["malformed_json_lines"] == [11]


def test_a_log_that_cannot_be_parsed_is_reported_and_leaves_no_file_behind(tmp_path: Path, monkeypatch) -> None:
    write_conn(tmp_path / "conn.log", 500)
    body = (tmp_path / "conn.log").read_text(encoding="utf-8")
    (tmp_path / "conn.log").write_text(body + "#fields\n", encoding="utf-8")  # an empty header after many rows
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "50")
    context = load_zeek_directory(tmp_path)
    assert len(context.connections) == 0
    assert "empty #fields header" in context.metadata["zeek_parse_diagnostics"]["conn"]["parse_error"]


def test_the_list_returning_helpers_still_work(tmp_path: Path) -> None:
    write_conn(tmp_path / "conn.log", 20)
    rows, diagnostic = _parse_zeek_log_with_diagnostics(tmp_path / "conn.log", "conn")
    assert isinstance(rows, list) and len(rows) == 20 and diagnostic["rows"] == 20
    assert isinstance(parse_zeek_log(tmp_path / "conn.log", "conn"), list)


def test_repeated_values_share_one_object_but_unique_ones_are_left_alone() -> None:
    cache = parser._ValueCache()
    first, second = "10.0.0.1", "".join(["10.0.", "0.1"])
    assert cache(first) is cache(second)
    long_value = "x" * 100
    assert cache(long_value) is long_value and cache(5) == 5 and cache(None) is None and cache(1.5) == 1.5


def test_the_context_still_answers_log_lookups_with_a_store(tmp_path: Path, monkeypatch) -> None:
    write_conn(tmp_path / "conn.log", 600)
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "100")
    context = load_zeek_directory(tmp_path)
    assert len(context.log("conn")) == 600 and context.log("conn") is context.connections
    assert context.log("dns") == [] and context.log("nothing") == []


# ---- memory ----------------------------------------------------------------------------------------------------
def test_a_large_log_needs_a_fraction_of_the_memory_of_a_list(tmp_path: Path, monkeypatch) -> None:
    write_conn(tmp_path / "conn.log", 40_000)

    def peak(resident: str) -> int:
        monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", resident)
        tracemalloc.start()
        context = load_zeek_directory(tmp_path)
        _current, high = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(context.connections) == 40_000
        return high

    everything_in_memory = peak("10000000")
    spilled = peak("2000")
    assert spilled < everything_in_memory * 0.25, (spilled, everything_in_memory)


# ---- the report ------------------------------------------------------------------------------------------------
def make_rows(count: int) -> list[dict]:
    rows = []
    for i in range(count):
        rows.append({
            "timestamp": 5000.0 - (i * 37 % 211),  # not in time order, with repeated times
            "uid": f"U{i:05d}", "source_ip": f"10.0.{i % 5}.{i % 40 + 1}", "source_port": 40000 + i % 100,
            "destination_ip": f"10.8.{i % 3}.{i % 9 + 1}" if i % 11 else f"8.8.{i % 4}.8", "destination_port": (53, 80, 502, 102)[i % 4],
            "protocol": "tcp", "service": "modbus" if i % 4 == 2 else "-", "zeek_state": ("SF", "S0", "OTH")[i % 3],
            "source_bytes": (i * 13) % 50 if i % 3 == 0 else None, "destination_bytes": (i * 7) % 40 if i % 3 == 0 else None, "history": "S",
        })
    return rows


def build(rows, results=()):
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    return build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=list(results))


def finding_for(device: str) -> dict:
    return {"module_id": "m1", "findings": [{"title": "t", "severity": "medium", "summary": "s", "devices": [device], "services": ["tcp"]}]}


@pytest.mark.parametrize("cap", [7, 40, 300, 0])
def test_the_listed_connections_are_exactly_the_ones_the_old_selection_chose(monkeypatch, cap) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", str(cap))
    rows = make_rows(300)
    results = [finding_for("10.0.2.3"), finding_for("8.8.1.8")]
    report = build(rows, results)
    listed = report["modules"]["connection_success_panel"]["connections"]
    # The oracle is the previous method: sort everything, build every row, then pick.
    ordered = sorted(rows, key=report_builder._connection_sort_key)
    everything = [report_builder_row(row) for row in ordered]
    devices = {"10.0.2.3", "8.8.1.8"}
    expected = report_builder._most_relevant_connections(everything, devices, {"modbus", "dnp3", "s7comm", "enip", "bacnet", "mms", "iec61850"}, cap) if cap and len(everything) > cap else everything
    listed = [{k: v for k, v in row.items() if k != "record_count"} for row in listed]
    if cap == 0 or cap >= 300:
        assert listed == expected
    else:
        # A limited list now keeps one record for every distinct connection before anything else (the old selection
        # chose by relevance and volume only), so it is a time-ordered subset of the rows with the limit's size.
        assert len(listed) == cap
        positions = [everything.index(row) for row in listed]
        assert positions == sorted(positions)
    summary = report["modules"]["connection_success_panel"]["summary"]
    assert summary["successful_count"] + summary["unsuccessful_count"] == 300
    assert summary["successful_count"] == sum(1 for row in everything if row["success"])


def report_builder_row(row: dict) -> dict:
    src, dst = row["source_ip"], row["destination_ip"]
    service = report_builder._service_name(row)
    state = row["zeek_state"]
    return {
        "src_endpoint.ip": src, "src_endpoint.port": row["source_port"], "dst_endpoint.ip": dst, "dst_endpoint.port": row["destination_port"],
        "service.name": service, "connection_info.protocol_name": "tcp",
        "connection_info.direction_name": "outbound" if not report_builder._public(src) and report_builder._public(dst) else None,
        "duration": None, "orig_bytes": row["source_bytes"], "resp_bytes": row["destination_bytes"], "state": state, "history": "S",
        "success": state in {"SF", "S1", "S2", "S3", "OTH"},
    }


def test_the_report_is_the_same_from_a_list_and_from_a_store_on_disk(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "50")
    rows = make_rows(500)
    store = RowStore(rows, resident_rows=30, chunk_rows=40)
    assert store.on_disk_rows > 400

    def scrub(value):
        if isinstance(value, dict):
            return {k: scrub(v) for k, v in value.items() if k not in {"report_id", "generated_at"}}
        return [scrub(v) for v in value] if isinstance(value, list) else value

    assert scrub(build(store)) == scrub(build(rows))
    store.close()


def test_connections_may_be_missing_or_empty() -> None:
    for connections in (None, [], RowStore()):
        report = build(connections)
        summary = report["modules"]["connection_success_panel"]
        assert summary["connections"] == [] and summary["summary"]["unique_connection_count"] == 0


def test_a_whole_report_pass_does_not_copy_the_rows(monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_REPORT_MAX_CONNECTIONS", "100")
    rows = make_rows(30_000)
    store = RowStore(rows, resident_rows=1000, chunk_rows=2000)
    del rows
    tracemalloc.start()
    report = build(store)
    _current, high = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert report["modules"]["connection_success_panel"]["summary"]["successful_count"] > 0
    assert high < 40_000_000, high  # a copy of 30,000 rows and their report entries is well over this
    store.close()


# ---- the detectors ---------------------------------------------------------------------------------------------
def test_every_detector_finds_the_same_thing_in_a_store_as_in_a_list(tmp_path: Path, monkeypatch) -> None:
    from dataclasses import asdict

    from backend.integration.detector_runtime import ensure_detector_package

    write_conn(tmp_path / "conn.log", 4000)
    _context_type, modules, _ = ensure_detector_package()
    metadata = {"segments": [{"cidr": "10.0.0.0/16", "name": "Corp", "role": "Enterprise"}, {"cidr": "10.9.0.0/16", "name": "Plant", "role": "OT"}]}

    def run(resident: str):
        monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", resident)
        context = load_zeek_directory(tmp_path)
        context.metadata.update(metadata)
        out = {}
        for module_id, module in sorted(modules.items()):
            result = module.analyze(context)
            out[module_id] = ([asdict(f) for f in result.findings], result.metrics)
        return context, out

    plain_context, plain = run("10000000")
    spilled_context, spilled = run("300")
    assert not isinstance(plain_context.connections, RowStore) or plain_context.connections.on_disk_rows == 0
    assert spilled_context.connections.on_disk_rows > 3000
    assert len(plain) == 75 and spilled == plain
    assert sum(len(findings) for findings, _ in plain.values()) > 0, "the data should make at least one detector fire"


def test_no_detector_changes_the_rows_it_reads(tmp_path: Path, monkeypatch) -> None:
    """A store hands out fresh rows from disk, so a detector must never rely on changing a context row.

    Run every detector over a plain list and check that nothing in any log was altered."""
    from backend.integration.detector_runtime import ensure_detector_package

    write_conn(tmp_path / "conn.log", 3000)
    lines = [json.dumps({"ts": 1000.0 + i, "uid": f"H{i}", "id.orig_h": f"10.0.0.{i % 9 + 1}", "id.orig_p": 41000 + i, "id.resp_h": "10.9.0.1", "id.resp_p": 80,
                         "method": "POST", "uri": "/login", "user_agent": "curl/8", "status_code": 401, "username": "admin"}) for i in range(600)]
    (tmp_path / "http.json").write_text("\n".join(lines), encoding="utf-8")
    monkeypatch.setenv("ELEVADR_ZEEK_RESIDENT_ROWS", "100000000")
    context = load_zeek_directory(tmp_path)
    context.metadata.update({"segments": [{"cidr": "10.0.0.0/16", "name": "Corp", "role": "Enterprise"}, {"cidr": "10.9.0.0/16", "name": "Plant", "role": "OT"}]})
    names = ("connections", "http", "dns", "ssl", "weird", "files")
    context_logs = {name: list(getattr(context, name)) for name in names}
    for name in names:
        setattr(context, name, context_logs[name])
    before = {name: json.dumps(rows, sort_keys=True, default=str) for name, rows in context_logs.items()}
    _context_type, modules, _ = ensure_detector_package()
    for module in modules.values():
        module.analyze(context)
    after = {name: json.dumps(rows, sort_keys=True, default=str) for name, rows in context_logs.items()}
    assert after == before


def test_spool_folders_left_by_a_killed_process_are_cleaned_up_but_nothing_else(tmp_path: Path) -> None:
    import time

    from elevadr_modules.zeek.rowstore import sweep_stale_spools

    old, fresh, other = tmp_path / "elevadr-rows-old", tmp_path / "elevadr-rows-fresh", tmp_path / "somebody-elses-folder"
    for folder in (old, fresh, other):
        folder.mkdir()
        (folder / "rows.bin").write_bytes(b"x")
    week_ago = time.time() - 7 * 24 * 3600
    for folder in (old, other):
        os.utime(folder, (week_ago, week_ago))
    assert sweep_stale_spools(directory=str(tmp_path)) == 1
    assert not old.exists() and fresh.exists() and other.exists()


def test_the_cleanup_works_where_the_platform_has_no_user_ids(tmp_path: Path, monkeypatch) -> None:
    """Windows has no os.getuid; the cleanup must still remove old spool folders there."""
    import time

    from elevadr_modules.zeek.rowstore import sweep_stale_spools

    old = tmp_path / "elevadr-rows-old"
    old.mkdir()
    week_ago = time.time() - 7 * 24 * 3600
    os.utime(old, (week_ago, week_ago))
    monkeypatch.delattr(os, "getuid", raising=False)
    assert sweep_stale_spools(directory=str(tmp_path)) == 1 and not old.exists()


# ---- building the report from a very large capture is quick and shows it is working ----------------------------------
def test_the_tie_breaker_is_built_only_when_two_connections_really_tie(monkeypatch) -> None:
    calls = {"count": 0}
    real = report_builder._stable_json_key

    def counting(value):
        calls["count"] += 1
        return real(value)

    monkeypatch.setattr(report_builder, "_stable_json_key", counting)
    rows = make_rows(500)
    ordered = sorted(rows, key=report_builder._connection_sort_key)
    assert calls["count"] == 0, "rows that differ in time, uid, address or port never need it"
    assert len(ordered) == 500
    twin = dict(rows[0], note="different")  # agrees with rows[0] on every field the key looks at first
    pair = sorted([twin, rows[0]], key=report_builder._connection_sort_key)
    assert calls["count"] > 0 and pair == sorted([twin, rows[0]], key=lambda row: (row["timestamp"], row["uid"], real(row)))


def test_the_order_is_exactly_what_building_the_string_for_every_row_gave() -> None:
    rows = make_rows(120)
    rows += [dict(row, extra=index % 3) for index, row in enumerate(rows[:60])]  # many exact ties on the leading fields
    rows += [dict(rows[5]), dict(rows[5])]  # identical rows

    def eager(row):
        return (*report_builder._connection_sort_key(row)[:-1], report_builder._stable_json_key(row))

    assert sorted(rows, key=report_builder._connection_sort_key) == sorted(rows, key=eager)


def test_a_row_marshal_cannot_hold_still_gets_a_key() -> None:
    odd = dict(make_rows(1)[0], strange={1, 2, 3}, other=object())
    key = report_builder._LazyRowKey(odd)
    assert key == report_builder._LazyRowKey(odd) and not key < report_builder._LazyRowKey(odd)


def test_the_report_says_how_far_it_has_got_and_can_be_cancelled() -> None:
    messages: list[str] = []
    rows = make_rows(60_000)

    def progress(stage, value, message, detail):
        messages.append(detail)
        if len(messages) == 2:
            raise RuntimeError("canceled")

    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    with pytest.raises(RuntimeError, match="canceled"):
        build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=rows), module_results=[], progress=progress)
    assert messages[0] == "Summarizing connections: 25,000 of 60,000" and messages[1] == "Summarizing connections: 50,000 of 60,000"


def test_a_small_capture_reports_no_progress_and_a_missing_callback_is_fine() -> None:
    seen: list[str] = []
    build(make_rows(100))  # no callback
    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=make_rows(100)), module_results=[], progress=lambda *a: seen.append(a[3]))
    assert seen == []
