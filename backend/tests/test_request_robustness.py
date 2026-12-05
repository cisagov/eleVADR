"""Regression tests for upload handling, error boundaries, capacity reservation and audit coverage."""
from __future__ import annotations

import glob
import http.client
import json
import threading
import time
import types
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from backend.auth.capture_store import StorageQuotaExceeded
from backend.auth.models import AuthPrincipal
from backend.integration import http_reference_server as server
from backend.integration.job_pool import JobPool

ALICE = AuthPrincipal("alice-id", "alice", True, "analyst")
READER = AuthPrincipal("reader-id", "reader", True, "read_only")
TOKENS = {"Bearer a": ALICE, "Bearer ro": READER}


class _Auth:
    config = types.SimpleNamespace(enabled=True, cors_origins=("http://127.0.0.1:5173",), jwt_expire_minutes=60)

    @staticmethod
    def current_principal(header):
        if header not in TOKENS:
            raise PermissionError("Authentication required")
        return TOKENS[header]

    def list_users(self, principal):
        raise PermissionError("Administrator access required")

    def account_exists(self, username):
        return False


class _Captures:
    def __init__(self):
        self.quota = False
        self.saved: list[int] = []

    def save_file(self, owner, username, filename, path):
        if self.quota:
            raise StorageQuotaExceeded("over quota")
        self.saved.append(Path(path).stat().st_size)
        return {"captureId": "cap1"}

    def get(self, owner, capture_id):
        return {"captureId": capture_id} if capture_id == "cap1" else None

    def delete(self, owner, capture_id):
        if not server.re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", capture_id):
            raise ValueError("Invalid capture id")
        return False


class _Reports:
    def load(self, owner, report_id):
        if not server.re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", report_id):
            raise ValueError("Invalid report id")
        return {"report_id": report_id}

    def check_capacity(self, owner):
        pass


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    audits: list[dict] = []
    ran: list[tuple] = []

    def fake_job(job_id, temp_path, *rest):
        ran.append((job_id, temp_path, rest, temp_path is not None and Path(temp_path).exists()))
        server._cleanup_upload(temp_path)

    captures = _Captures()
    monkeypatch.setattr(server, "_AUTH_SERVICE", _Auth())
    monkeypatch.setattr(server, "_AUDIT_STORE", types.SimpleNamespace(record=lambda **kw: audits.append(kw)))
    monkeypatch.setattr(server, "_CAPTURE_STORE", captures)
    monkeypatch.setattr(server, "_REPORT_STORE", _Reports())
    monkeypatch.setattr(server, "_run_analysis_job", fake_job)
    monkeypatch.setattr(server, "_run_discovery_job", fake_job)
    monkeypatch.setattr(server, "_JOB_POOL", JobPool(workers=1, queue_size=1, per_user=0))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def call(method, path, body=None, headers=None, token="Bearer a"):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        connection.request(method, path, body=body, headers={"Authorization": token, **(headers or {})})
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, raw

    def settle():
        for _ in range(100):
            stats = server._JOB_POOL.stats()
            if not glob.glob(str(tmp_path / "elevadr-job-*")) and not stats["running"] and not stats["waiting"]:
                return
            time.sleep(0.05)

    yield types.SimpleNamespace(call=call, audits=audits, ran=ran, captures=captures, tmp=tmp_path, settle=settle)
    httpd.shutdown()
    httpd.server_close()


def _form(fields):
    boundary = "----test"
    body = b""
    for name, filename, data in fields:
        body += f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'.encode()
        body += (f'; filename="{filename}"'.encode() if filename else b"") + b"\r\n\r\n" + data + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return body, {"Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(len(body))}


def _job_dirs(api):
    return glob.glob(str(api.tmp / "elevadr-job-*"))


def _wait_until(condition, seconds: float = 3.0) -> bool:
    """The handler releases its slot and deletes the upload just after the response is written."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.02)
    return condition()


def test_discovery_upload_is_streamed_into_a_private_directory_and_cleaned_up(api) -> None:
    body, headers = _form([("file", "cap.pcap", b"P" * 3_000_000)])
    status, payload = api.call("POST", server.DISCOVERY_PATH, body, headers)
    assert status == 202 and payload["status"] == "queued"
    api.settle()
    job_id, temp_path, _rest, existed = api.ran[0]
    assert existed and Path(temp_path).parent.name.startswith("elevadr-job-"), "the job saw its file in a private dir"
    assert _job_dirs(api) == []


def test_an_unknown_capture_id_leaves_no_job_directory_registry_entry_or_reservation(api, monkeypatch) -> None:
    monkeypatch.setattr(server, "_evidence_snapshot", lambda token, owner_id=None: {"filename": "capture.pcap"})
    monkeypatch.setattr(server, "_acquire_evidence", lambda *a, **k: {})
    monkeypatch.setattr(server, "_release_evidence", lambda token: None)
    before = dict(server._ANALYSIS_JOBS)
    body, headers = _form([("profile", None, b'{"schemaVersion":3}'), ("evidenceToken", None, b"a" * 32), ("captureId", None, b"nope")])
    status, payload = api.call("POST", server.PCAP_PATH, body, headers)
    assert status == 404 and payload["error"] == "capture_not_found"
    assert dict(server._ANALYSIS_JOBS) == before
    assert _wait_until(lambda: _job_dirs(api) == [] and server._JOB_POOL._active == 0)


def test_a_full_storage_quota_is_a_413_before_any_job_exists(api) -> None:
    api.captures.quota = True
    before = dict(server._ANALYSIS_JOBS)
    body, headers = _form([("file", "cap.pcap", b"PCAP"), ("profile", None, b'{"schemaVersion":3}')])
    status, payload = api.call("POST", server.PCAP_PATH, body, headers)
    assert status == 413 and payload["error"] == "storage_quota_exceeded"
    assert dict(server._ANALYSIS_JOBS) == before
    assert _wait_until(lambda: _job_dirs(api) == [] and server._JOB_POOL._active == 0)


def test_a_failure_after_the_slot_is_reserved_releases_it(api, monkeypatch) -> None:
    class Exploding:
        released = 0
        def reserve(self, owner=None): pass
        def release(self, owner=None): Exploding.released += 1
        def submit(self, *a, **k): raise KeyError("internal detail")
        def stats(self): return {}
    monkeypatch.setattr(server, "_JOB_POOL", Exploding())
    body, headers = _form([("file", "cap.pcap", b"PCAP")])
    status, payload = api.call("POST", server.DISCOVERY_PATH, body, headers)
    assert status == 500 and "internal detail" not in json.dumps(payload)
    assert _wait_until(lambda: Exploding.released == 1 and _job_dirs(api) == [])


def test_malformed_multipart_is_a_400_and_cleans_up(api) -> None:
    status, payload = api.call("POST", server.DISCOVERY_PATH, b"garbage", {"Content-Type": "multipart/form-data; boundary=zz", "Content-Length": "7"})
    assert status == 400
    assert _wait_until(lambda: _job_dirs(api) == [] and server._JOB_POOL._active == 0)


def test_malformed_ids_are_400_not_a_dropped_connection(api) -> None:
    assert api.call("GET", "/api/v1/reports/ab%20c")[0] == 400
    assert api.call("DELETE", "/api/v1/captures/a%20b")[0] == 400


def test_a_query_string_is_not_part_of_an_id(api) -> None:
    assert api.call("GET", "/api/v1/reports/abc?x=1") == (200, {"report": {"report_id": "abc"}})


def test_an_unexpected_error_is_a_generic_500(api, monkeypatch) -> None:
    monkeypatch.setattr(server, "_REPORT_STORE", types.SimpleNamespace(load=lambda *a: (_ for _ in ()).throw(KeyError("secret path C:\\x\\y"))))
    status, payload = api.call("GET", "/api/v1/reports/abc")
    assert status == 500 and "secret" not in json.dumps(payload)


def test_a_non_text_role_is_rejected_cleanly(api, monkeypatch) -> None:
    admin = AuthPrincipal("admin-id", "root", True, "admin")
    TOKENS["Bearer admin"] = admin
    try:
        body = json.dumps({"role": []}).encode()
        status, payload = api.call("PATCH", "/api/v1/users/u1", body, {"Content-Type": "application/json", "Content-Length": str(len(body))}, token="Bearer admin")
        assert status == 400 and payload["error"] == "invalid_user_update"
    finally:
        TOKENS.pop("Bearer admin")


def test_denied_requests_are_audited(api) -> None:
    assert api.call("GET", "/api/v1/users")[0] == 403
    assert api.audits[-1]["action"] == "access.denied" and api.audits[-1]["result"] == "denied"
    api.audits.clear()
    assert api.call("POST", "/api/v1/context-profiles", b"{}", {"Content-Type": "application/json", "Content-Length": "2"}, token="Bearer ro")[0] == 403
    assert api.audits[-1]["metadata"]["reason"] == "read_only"


def test_inline_analysis_is_bounded(api) -> None:
    held = [server._INLINE_ANALYSES.acquire() for _ in range(server._inline_analysis_limit())]
    try:
        assert api.call("POST", server.ANALYSIS_PATH, b"{}", {"Content-Type": "application/json", "Content-Length": "2"})[0] == 429
    finally:
        for _ in held:
            server._INLINE_ANALYSES.release()


def test_error_messages_hide_paths_and_unexpected_types() -> None:
    assert server._public_error(KeyError("C:\\Users\\bob\\x")) == server.GENERIC_FAILURE
    message = server._public_error(RuntimeError("Zeek execution failed: bad /tmp/elevadr-job-1/upload.pcap\nstack"))
    assert "/tmp" not in message and "stack" not in message and message.startswith("Zeek execution failed")
