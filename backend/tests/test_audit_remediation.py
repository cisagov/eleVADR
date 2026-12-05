"""Regression tests for the backend audit remediation (notes shape, password size, Zeek log cap, locks)."""
from __future__ import annotations

import sys
import threading
import time

import pytest

from backend.auth import limits
from backend.auth.report_store import validate_notes
from backend.auth.security import MAX_PASSWORD_CHARS, hash_password, verify_password
from backend.runtime import zeek_runtime as zr


@pytest.mark.parametrize("notes", [
    ({"a": 1}, {}, {}),                      # non-text note
    ([], {}, {}),                            # wrong container
    ({}, {}, {"k": "not-an-object"}),        # override must be an object of text
    ({}, {}, {"k": {"a": {"deep": "x"}}}),   # nesting beyond one level
    ({"k" * 600: "v"}, {}, {}),              # absurd key
])
def test_notes_must_have_the_documented_shape(notes) -> None:
    with pytest.raises(ValueError):
        validate_notes(*notes)


def test_well_formed_notes_pass_unchanged() -> None:
    assert validate_notes({"a": "b"}, {"c": "d"}, {"e": {"f": "g"}}) == ({"a": "b"}, {"c": "d"}, {"e": {"f": "g"}})


def test_passwords_have_an_upper_bound() -> None:
    with pytest.raises(ValueError, match="exceed"):
        hash_password("x" * (MAX_PASSWORD_CHARS + 1))
    assert verify_password("x" * (MAX_PASSWORD_CHARS + 1), "irrelevant-hash") is False


def test_zeek_is_stopped_when_its_logs_grow_past_the_cap(tmp_path) -> None:
    command = [sys.executable, "-c", f"import time; open(r'{tmp_path}/conn.log','w').write('x'*3_000_000); time.sleep(30)"]
    started = time.monotonic()
    with pytest.raises(zr.ZeekOutputTooLarge):
        zr._run_zeek_with_activity(
            command, output_path=tmp_path, progress=None, heartbeat_seconds=0.2,
            max_output_bytes=1_000_000, timeout_seconds=60,
        )
    assert time.monotonic() - started < 15


def test_zeek_log_cap_setting(monkeypatch) -> None:
    monkeypatch.delenv("ELEVADR_ZEEK_MAX_LOG_MB", raising=False)
    assert zr._zeek_max_output_bytes() == zr.DEFAULT_ZEEK_MAX_LOG_MB * 1024 * 1024
    monkeypatch.setenv("ELEVADR_ZEEK_MAX_LOG_MB", "0")
    assert zr._zeek_max_output_bytes() is None
    monkeypatch.setenv("ELEVADR_ZEEK_MAX_LOG_MB", "junk")
    assert zr._zeek_max_output_bytes() == zr.DEFAULT_ZEEK_MAX_LOG_MB * 1024 * 1024


class _Collection:
    """Counts like Mongo; the sleep widens the check-then-write window so a missing lock would show."""

    def __init__(self):
        self.rows: list[dict] = []

    def count_documents(self, query):
        time.sleep(0.01)
        return sum(1 for row in self.rows if all(row.get(k) == v for k, v in query.items()))


def test_the_save_lock_makes_cap_check_and_write_one_step(monkeypatch) -> None:
    collection = _Collection()
    monkeypatch.setenv("ELEVADR_MAX_CONTEXT_PROFILES", "3")

    def save(index: int) -> None:
        try:
            with limits.SAVE_LOCK:
                limits.ensure_room(collection, {"owner": "a"}, {"owner": "a", "id": index}, limit=3, label="profiles")
                collection.rows.append({"owner": "a", "id": index})
        except limits.SavedItemLimitError:
            pass

    threads = [threading.Thread(target=save, args=(i,)) for i in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(collection.rows) == 3


# ---- second audit pass ------------------------------------------------------------------------------------------

import io
import os
import socket
import types
from http.server import ThreadingHTTPServer
from pathlib import Path

from backend.integration import http_reference_server as server
from backend.integration.multipart_stream import MultipartError, parse_multipart
from backend.integration.pcap_analysis import redact_report_findings


def test_both_copies_of_every_finding_are_redacted() -> None:
    finding = {"title": "t", "evidence": {"password": "hunter2", "uri": "/x?token=abc&a=1"}, "metadata": {"community": "public"}}
    report = {"arch_insights": {"detector_findings": [dict(finding)], "detector_results": [{"module_id": "m", "findings": [dict(finding)]}]}}
    assert redact_report_findings(report) >= 6
    text = repr(report)
    assert "hunter2" not in text and "token=abc" not in text and "public" not in text


def test_symlinked_zeek_logs_are_ignored(tmp_path) -> None:
    from backend.integration.detector_runtime import ensure_detector_package

    ensure_detector_package()
    from elevadr_modules.zeek.parser import _find_log

    secret = tmp_path / "secret.txt"
    secret.write_text("password=hunter2")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "dns.log").write_text("#fields\tts\n")
    try:
        os.symlink(secret, evidence / "conn.log")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not permitted here")
    assert _find_log(evidence, "conn") is None
    assert _find_log(evidence, "dns") == evidence / "dns.log"


def test_zeek_containers_are_labelled_so_the_start_script_can_remove_orphans(tmp_path, monkeypatch) -> None:
    captured: dict = {}
    runtime = zr.ZeekRuntime(kind="docker", command=("docker",), docker_image="img")
    monkeypatch.setattr(zr, "_ensure_docker_image", lambda *a, **k: None)
    monkeypatch.setattr(zr, "_verify_image_digest", lambda *a, **k: None)
    monkeypatch.setattr(zr, "_run_zeek_with_activity", lambda command, **k: captured.update(command=command))
    pcap = tmp_path / "x.pcap"
    pcap.write_bytes(b"x")
    (tmp_path / "out").mkdir()
    zr._run_docker(runtime, pcap, tmp_path / "out", None)
    command = captured["command"]
    assert "elevadr.managed=true" in command and "elevadr.component=zeek" in command


class _Trickle:
    def read(self, size):
        time.sleep(0.03)
        return b"x"


def test_a_trickled_upload_is_cut_off(tmp_path) -> None:
    started = time.monotonic()
    with pytest.raises(MultipartError, match="too long"):
        parse_multipart(_Trickle(), 10_000, "multipart/form-data; boundary=B", file_dir=tmp_path, max_seconds=0.2)
    assert time.monotonic() - started < 5


def test_upload_deadline_setting(monkeypatch) -> None:
    monkeypatch.delenv("ELEVADR_UPLOAD_TIMEOUT_SECONDS", raising=False)
    assert server._upload_deadline_seconds() == 1800.0
    monkeypatch.setenv("ELEVADR_UPLOAD_TIMEOUT_SECONDS", "0")
    assert server._upload_deadline_seconds() is None


def test_connections_over_the_ceiling_get_503() -> None:
    httpd = server.BoundedThreadingHTTPServer(("127.0.0.1", 0), server.Handler, max_connections=1)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    first = socket.create_connection(("127.0.0.1", port))  # idle: occupies the only slot
    try:
        time.sleep(0.3)
        second = socket.create_connection(("127.0.0.1", port), timeout=5)
        assert second.recv(200).startswith(b"HTTP/1.1 503")
        second.close()
    finally:
        first.close()
        httpd.shutdown()
        httpd.server_close()


def test_a_released_connection_slot_is_reusable() -> None:
    httpd = server.BoundedThreadingHTTPServer(("127.0.0.1", 0), server.Handler, max_connections=1)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    try:
        for _ in range(3):  # each request finishes and must free the slot for the next
            conn = socket.create_connection(("127.0.0.1", port), timeout=5)
            conn.sendall(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            assert conn.recv(100).startswith(b"HTTP/1.")
            conn.close()
            time.sleep(0.2)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_denied_audit_records_are_rate_limited(monkeypatch) -> None:
    rows: list[dict] = []
    monkeypatch.setattr(server, "_AUDIT_STORE", types.SimpleNamespace(record=lambda **kw: rows.append(kw)))
    server._DENIED_AUDIT_TIMES.clear()
    user = types.SimpleNamespace(user_id="u1", username="u1")
    for _ in range(server.DENIED_AUDIT_PER_MINUTE * 3):
        server._audit("access.denied", "denied", user)
    assert len(rows) == server.DENIED_AUDIT_PER_MINUTE
    server._audit("access.denied", "denied", types.SimpleNamespace(user_id="u2", username="u2"))
    assert len(rows) == server.DENIED_AUDIT_PER_MINUTE + 1, "another account is not affected"
    server._audit("auth.login", "success", user)
    assert len(rows) == server.DENIED_AUDIT_PER_MINUTE + 2, "only denials are limited"
