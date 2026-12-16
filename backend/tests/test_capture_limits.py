"""Large captures: limits that scale, a free-disk check before the job, and Zeek failures explained."""

from __future__ import annotations

import sys
from collections import namedtuple
from pathlib import Path

import pytest

from backend.auth.capture_store import StorageQuotaExceeded
from backend.integration import http_reference_server as server
from backend.runtime import capture_limits as limits
from backend.runtime import zeek_runtime as zr
from backend.runtime.capture_limits import GIB, MIB, InsufficientDiskSpace, check_free_space, explain_zeek_exit

Usage = namedtuple("Usage", "total used free")


def free(monkeypatch, amount: int) -> None:
    monkeypatch.setattr(limits.shutil, "disk_usage", lambda _path: Usage(10**13, 10**13 - amount, amount))


# ---- limits that grow with the capture -----------------------------------------------------------------------------
@pytest.mark.parametrize("size, expected", [
    (None, 3600), (0, 3600), (-5, 3600), (50 * MIB, 3600), (2 * GIB, 3600), (4 * GIB, 3600), (10 * GIB, 9000), (40 * GIB, 36000),
])
def test_the_time_limit_is_an_hour_or_longer_for_a_very_big_capture(size, expected) -> None:
    assert limits.scaled_timeout_seconds(size) == expected


@pytest.mark.parametrize("size, expected", [
    (None, 2048 * MIB), (0, 2048 * MIB), (100 * MIB, 2048 * MIB), (2 * GIB, 2 * GIB), (3 * GIB, 3 * GIB), (20 * GIB, 20 * GIB),
])
def test_the_log_cap_is_two_gib_or_the_size_of_a_bigger_capture(size, expected) -> None:
    assert limits.scaled_log_cap_bytes(size) == expected


def test_the_zeek_settings_use_the_scaled_values_unless_an_administrator_set_them(monkeypatch) -> None:
    for name in ("ELEVADR_ZEEK_TIMEOUT_SECONDS", "ELEVADR_ZEEK_MAX_LOG_MB"):
        monkeypatch.delenv(name, raising=False)
    assert zr._zeek_timeout_seconds(10 * GIB) == 9000 and zr._zeek_timeout_seconds() == 3600
    assert zr._zeek_max_output_bytes(5 * GIB) == 5 * GIB and zr._zeek_max_output_bytes() == 2048 * MIB
    monkeypatch.setenv("ELEVADR_ZEEK_TIMEOUT_SECONDS", "120")
    monkeypatch.setenv("ELEVADR_ZEEK_MAX_LOG_MB", "500")
    assert zr._zeek_timeout_seconds(10 * GIB) == 120 and zr._zeek_max_output_bytes(10 * GIB) == 500 * MIB
    monkeypatch.setenv("ELEVADR_ZEEK_TIMEOUT_SECONDS", "0")
    monkeypatch.setenv("ELEVADR_ZEEK_MAX_LOG_MB", "0")
    assert zr._zeek_timeout_seconds(10 * GIB) is None and zr._zeek_max_output_bytes(10 * GIB) is None
    monkeypatch.setenv("ELEVADR_ZEEK_TIMEOUT_SECONDS", "junk")
    monkeypatch.setenv("ELEVADR_ZEEK_MAX_LOG_MB", "junk")
    assert zr._zeek_timeout_seconds(10 * GIB) == 9000 and zr._zeek_max_output_bytes(10 * GIB) == 10 * GIB


# ---- the free-disk check -----------------------------------------------------------------------------------------
def test_enough_room_passes_and_too_little_is_refused_with_a_plain_message(tmp_path: Path, monkeypatch) -> None:
    free(monkeypatch, 5 * GIB)
    check_free_space([("Zeek's logs", tmp_path, 2 * GIB)])
    with pytest.raises(InsufficientDiskSpace) as caught:
        check_free_space([("Zeek's logs", tmp_path, 6 * GIB)])
    message = str(caught.value)
    assert "Zeek's logs" in message and "free" in message and "TMPDIR" in message and "ELEVADR_STORAGE_ROOT" in message
    assert str(tmp_path) not in message, "folders are not shown to analysts"
    assert "\n" not in message and len(message) < 500, "one line that survives the error filter"


def test_needs_on_the_same_drive_are_added_together(tmp_path: Path, monkeypatch) -> None:
    free(monkeypatch, 5 * GIB)
    one, two = tmp_path / "logs", tmp_path / "temp"
    check_free_space([("a", one, 3 * GIB)])
    check_free_space([("b", two, 3 * GIB)])
    with pytest.raises(InsufficientDiskSpace) as caught:  # each fits alone, together they do not
        check_free_space([("Zeek's logs", one, 3 * GIB), ("the temporary files", two, 3 * GIB)])
    assert "Zeek's logs and the temporary files" in str(caught.value)


def test_a_margin_is_kept_and_the_edges_are_handled(tmp_path: Path, monkeypatch) -> None:
    free(monkeypatch, 1 * GIB)
    with pytest.raises(InsufficientDiskSpace):
        check_free_space([("x", tmp_path, 1 * GIB)])  # exactly the free space is not enough: nothing would be left
    check_free_space([("x", tmp_path, 0)])
    check_free_space([("x", tmp_path / "does" / "not" / "exist" / "yet", 100 * MIB)])  # the nearest existing folder is checked
    check_free_space([])


def test_it_can_be_switched_off_and_a_drive_it_cannot_read_does_not_block(tmp_path: Path, monkeypatch) -> None:
    free(monkeypatch, 1 * MIB)
    monkeypatch.setenv("ELEVADR_DISK_CHECK", "off")
    check_free_space([("x", tmp_path, 50 * GIB)])
    monkeypatch.delenv("ELEVADR_DISK_CHECK")
    with pytest.raises(InsufficientDiskSpace):
        check_free_space([("x", tmp_path, 50 * GIB)])

    def broken(_path):
        raise OSError("not readable")

    monkeypatch.setattr(limits.shutil, "disk_usage", broken)
    check_free_space([("x", tmp_path, 50 * GIB)])


def test_the_logs_estimate_is_the_capture_size_but_never_more_than_the_cap() -> None:
    assert limits.estimate_logs_bytes(1 * GIB, 2 * GIB) == 1 * GIB
    assert limits.estimate_logs_bytes(9 * GIB, 2 * GIB) == 2 * GIB
    assert limits.estimate_logs_bytes(9 * GIB, None) == 9 * GIB


def test_zeek_is_not_started_when_there_is_no_room(tmp_path: Path, monkeypatch) -> None:
    pcap = tmp_path / "big.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 4096)
    monkeypatch.setattr(zr, "_size_of", lambda _p: 6 * GIB)  # pretend it is a 6 GB capture
    free(monkeypatch, 2 * GIB)
    monkeypatch.setattr(zr, "resolve_zeek_runtime", lambda: pytest.fail("Zeek must not be started"))
    with pytest.raises(InsufficientDiskSpace):
        zr.run_zeek_on_pcap(pcap, output_dir=tmp_path / "out")


def test_reading_saved_evidence_checks_room_for_the_temporary_files(tmp_path: Path, monkeypatch) -> None:
    from backend.integration import pcap_analysis

    (tmp_path / "conn.log").write_bytes(b"x" * 1024)
    monkeypatch.setattr(pcap_analysis, "validate_profile_v3", lambda profile: None)
    monkeypatch.setattr(Path, "stat", _fake_big_stat(Path.stat, "conn.log", 3 * GIB))
    free(monkeypatch, 1 * GIB)
    with pytest.raises(InsufficientDiskSpace):
        pcap_analysis.analyze_zeek_evidence_to_report(tmp_path, {"name": "x"}, source_filename="x.pcap")


def _fake_big_stat(real, name: str, size: int):
    import os

    def fake(self, *args, **kwargs):
        result = real(self, *args, **kwargs)
        if self.name != name:
            return result
        values = list(result)
        values[6] = size
        return os.stat_result(values)

    return fake


class _Rows(list):
    def sort(self, *_a):
        return self

    def limit(self, n):
        return _Rows(self[:n])


class _Collection:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def _match(self, row, query):
        return all(row.get(key) == value for key, value in query.items())

    def find_one(self, query):
        return next((row for row in self.rows if self._match(row, query)), None)

    def insert_one(self, doc):
        self.rows.append(dict(doc, _id=len(self.rows) + 1))

    def update_one(self, query, update, **_kwargs):
        row = self.find_one(query)
        if row:
            row.update(update.get("$set", {}))

    def find(self, query):
        return _Rows(row for row in self.rows if self._match(row, query))

    def delete_one(self, query):
        self.rows = [row for row in self.rows if not self._match(row, query)]


class _Config:
    mongodb_uri = "mongodb://unused"
    mongodb_database = "elevadr"
    pcap_retention_days = 0
    pcap_storage_limit_bytes = 0


def _store(tmp_path):
    from backend.auth.capture_store import MongoCaptureStore

    store = MongoCaptureStore(_Config())
    store.root = tmp_path
    store._captures = _Collection()
    return store


def test_a_retained_copy_that_does_not_fit_is_skipped_not_fatal(tmp_path: Path, monkeypatch) -> None:
    store = _store(tmp_path)
    source = tmp_path / "in.pcap"
    source.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 5000)
    assert store.save_file("u", "user", "in.pcap", source)["captureId"], "with room it is kept"
    free(monkeypatch, 1 * MIB)
    other = tmp_path / "other.pcap"
    other.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x01" * 5000)
    with pytest.raises(StorageQuotaExceeded) as caught:  # the error the discovery job already treats as "analysis goes on"
        store.save_file("u", "user", "other.pcap", other)
    assert "retained copy" in str(caught.value)
    assert len(store._captures.rows) == 1 and not list((tmp_path / "users" / "u" / "pcaps").glob(".*.tmp"))


# ---- Zeek failures in plain words ----------------------------------------------------------------------------------
def test_an_out_of_memory_kill_in_docker_says_what_to_change() -> None:
    message = explain_zeek_exit(137, "", docker=True, memory_setting="4g")
    assert "ELEVADR_ZEEK_MEMORY" in message and "4g" in message and "Docker Desktop" in message and "memory" in message


def test_the_same_kill_without_docker_does_not_talk_about_docker() -> None:
    message = explain_zeek_exit(-9, "", docker=False, memory_setting="4g")
    assert "ELEVADR_ZEEK_MEMORY" in message and "Docker" not in message and "limited to" not in message


@pytest.mark.parametrize("code, output, fragment", [
    (1, "error: No space left on device", "ran out of disk space"),
    (1, "Disk quota exceeded", "ran out of disk space"),
    (139, "", "crashed"),
    (-11, "", "crashed"),
    (125, "", "Docker could not start"),
])
def test_other_known_failures_have_advice(code, output, fragment) -> None:
    assert fragment in explain_zeek_exit(code, output, docker=True)


def test_an_unknown_failure_is_left_to_zeeks_own_output() -> None:
    assert explain_zeek_exit(1, "fatal error in <command-line>: bad thing", docker=True) == ""
    assert explain_zeek_exit(125, "", docker=False) == ""


@pytest.mark.parametrize("code, docker, fragment", [(137, True, "ELEVADR_ZEEK_MEMORY"), (1, False, "Zeek execution failed: boom")])
def test_a_run_that_fails_reports_the_advice_or_zeeks_output(tmp_path: Path, monkeypatch, code, docker, fragment) -> None:
    monkeypatch.setenv("ELEVADR_ZEEK_MEMORY", "2g")
    script = f"import sys; print('boom'); sys.exit({code})"
    with pytest.raises(RuntimeError) as caught:
        zr._run_zeek_with_activity([sys.executable, "-c", script], output_path=tmp_path, progress=None, heartbeat_seconds=0.05, docker=docker)
    assert fragment in str(caught.value)
    if code == 137:
        assert "2g" in str(caught.value), "the container's actual limit is named"


# ---- what reaches the analyst ----------------------------------------------------------------------------------------
def test_the_longest_advice_reaches_the_analyst_whole() -> None:
    message = explain_zeek_exit(137, "", docker=True, memory_setting="4g")
    assert len(message) > 300, "it used to be cut off at 300 characters"
    assert server._public_error(RuntimeError(message)) == message


def test_a_disk_space_failure_gets_its_own_code_in_a_discovery_job(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace

    pcap = tmp_path / "in.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 64)

    def refuse(*_a, **_k):
        raise InsufficientDiskSpace("Not enough free disk space for Zeek's logs: about 9.0 GB is needed and 1.0 GB is free.")

    monkeypatch.setattr(server, "discover_context_with_retained_evidence", refuse)
    monkeypatch.setattr(server, "_ensure_evidence_cache_root", lambda: tmp_path)
    job_id = "job-disk"
    server.Handler._register_discovery_job(SimpleNamespace(), job_id, None, "in.pcap", "queued")
    server._run_discovery_job(job_id, pcap, "in.pcap", None, None)
    job = server._job_snapshot(job_id)
    assert job["status"] == "failed" and job["error"] == "insufficient_disk_space" and "Not enough free disk space" in job["message"]
