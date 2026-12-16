"""The system's own Open dialog, used instead of an upload when the backend runs on the user's computer."""

from __future__ import annotations

import base64
import http.client
import json
import struct
import subprocess
import sys
import threading
import types
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from backend.auth.models import AuthPrincipal
from backend.integration import http_reference_server as server
from backend.integration import native_dialog
from backend.integration.job_pool import JobPool

PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"\x00" * 100


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def fake_run(result=None, *, raises=None, seen=None):
    def run(command, **kwargs):
        if seen is not None:
            seen.append((command, kwargs))
        if raises is not None:
            raise raises
        return result

    return run


@pytest.fixture
def has_dialog(monkeypatch):
    monkeypatch.setattr(native_dialog, "_command", lambda reports_only=False: ["zenity", "--file-selection"])


# ---- what the dialog returns -----------------------------------------------------------------------------------------
def test_the_chosen_path_is_returned_without_the_trailing_newline(has_dialog) -> None:
    assert native_dialog.pick_capture_file(run=fake_run(completed(0, "/home/me/captures/site.pcap\n"))) == "/home/me/captures/site.pcap"
    assert native_dialog.pick_capture_file(run=fake_run(completed(0, "C:\\caps\\site.pcap"))) == "C:\\caps\\site.pcap"
    assert native_dialog.pick_capture_file(run=fake_run(completed(0, "C:\\captures\\sitio-ñ.pcap\r\n"))) == "C:\\captures\\sitio-ñ.pcap"


@pytest.mark.parametrize("result", [completed(0, ""), completed(1, ""), completed(1, "", "User canceled. (-128)"), completed(1, "", "Dialog was cancelled")])
def test_cancelling_is_not_an_error(has_dialog, result) -> None:
    assert native_dialog.pick_capture_file(run=fake_run(result)) is None


@pytest.mark.parametrize("result, fragment", [
    (completed(1, "", "Gtk-WARNING: cannot open display: :0"), "cannot open display"),
    (completed(127, "", "zenity: command not found"), "command not found"),
    (completed(5, "", ""), "exit code 5"),
])
def test_a_dialog_that_could_not_be_shown_says_why(has_dialog, result, fragment) -> None:
    with pytest.raises(native_dialog.NativeDialogUnavailable, match=fragment):
        native_dialog.pick_capture_file(run=fake_run(result))


def test_a_dialog_left_open_too_long_or_a_missing_tool_is_reported(has_dialog) -> None:
    with pytest.raises(native_dialog.NativeDialogUnavailable, match="too long"):
        native_dialog.pick_capture_file(run=fake_run(raises=subprocess.TimeoutExpired("zenity", 1)))
    with pytest.raises(native_dialog.NativeDialogUnavailable, match="could not be started"):
        native_dialog.pick_capture_file(run=fake_run(raises=FileNotFoundError(2, "No such file")))


def test_nothing_is_run_when_no_dialog_can_be_shown(monkeypatch) -> None:
    monkeypatch.setattr(native_dialog, "_command", lambda reports_only=False: None)
    assert native_dialog.available() is False
    with pytest.raises(native_dialog.NativeDialogUnavailable):
        native_dialog.pick_capture_file(run=fake_run(raises=AssertionError("must not run")))


def test_only_one_dialog_is_open_at_a_time(has_dialog) -> None:
    release = threading.Event()
    inside = threading.Event()

    def slow(command, **kwargs):
        inside.set()
        release.wait(5)
        return completed(0, "/a.pcap")

    outcome: list = []
    thread = threading.Thread(target=lambda: outcome.append(native_dialog.pick_capture_file(run=slow)))
    thread.start()
    assert inside.wait(5)
    with pytest.raises(native_dialog.NativeDialogBusy):
        native_dialog.pick_capture_file(run=fake_run(completed(0, "/b.pcap")))
    release.set()
    thread.join(5)
    assert outcome == ["/a.pcap"]
    assert native_dialog.pick_capture_file(run=fake_run(completed(0, "/c.pcap"))) == "/c.pcap", "the lock is released afterwards"


def test_the_dialog_runs_with_a_time_limit_and_no_shell(has_dialog) -> None:
    seen: list = []
    native_dialog.pick_capture_file(30.0, run=fake_run(completed(0, "/a.pcap"), seen=seen))
    command, kwargs = seen[0]
    assert isinstance(command, list) and kwargs["timeout"] == 30.0 and "shell" not in kwargs and kwargs["capture_output"] is True


# ---- the commands for each system --------------------------------------------------------------------------------------
def test_windows_uses_the_standard_dialog_through_an_encoded_script(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: "C:\\Windows\\powershell.exe" if "powershell" in name else None)
    command = native_dialog._command()
    assert command[0] == "powershell.exe" and "-STA" in command and "-EncodedCommand" in command
    script = base64.b64decode(command[-1]).decode("utf-16-le")
    assert "OpenFileDialog" in script and "TopMost" in script and "ShowDialog($owner)" in script
    assert "$env:ELEVADR_DIALOG_FILTER" in script, "the filter is passed in, not built into the script"
    assert "*.pcap;*.pcapng;*.json" in native_dialog.WINDOWS_FILTER and native_dialog.WINDOWS_REPORT_FILTER.startswith("eleVADR reports")


def test_linux_needs_a_desktop_and_a_dialog_tool(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert native_dialog._command() is None, "no desktop session"
    monkeypatch.setenv("DISPLAY", ":0")
    assert native_dialog._command()[0] == "zenity"
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: "/usr/bin/kdialog" if name == "kdialog" else None)
    assert native_dialog._command()[0] == "kdialog"
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: None)
    assert native_dialog._command() is None, "no tool"


def test_macos_uses_applescript(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: "/usr/bin/osascript")
    assert native_dialog._command()[0] == "osascript"


# ---- the web routes -------------------------------------------------------------------------------------------------------
ANALYST = AuthPrincipal("alice-id", "alice", True, "analyst")
READER = AuthPrincipal("reader-id", "reader", True, "read_only")


class _Auth:
    config = types.SimpleNamespace(enabled=True, cors_origins=("http://127.0.0.1:5173",), jwt_expire_minutes=60)

    @staticmethod
    def current_principal(header):
        principals = {"Bearer a": ANALYST, "Bearer ro": READER}
        if header not in principals:
            raise PermissionError("Authentication required")
        return principals[header]


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_AUTH_SERVICE", _Auth())
    monkeypatch.setattr(server, "_AUDIT_STORE", types.SimpleNamespace(record=lambda **kw: None))
    monkeypatch.setattr(server, "_CAPTURE_STORE", None)
    monkeypatch.setattr(server, "_JOB_POOL", JobPool(workers=1, queue_size=1, per_user=0))
    monkeypatch.setattr(server, "_LOCAL_FILES_ENABLED", True)
    monkeypatch.setattr(server, "_LOCAL_FILES_FOLDERS", ())
    monkeypatch.setattr(server, "_BOUND_TO_LOOPBACK", True)
    monkeypatch.setattr(native_dialog, "available", lambda: True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def call(method, path, token="Bearer a", payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        headers = {"Authorization": token} if token else {}
        body = json.dumps(payload).encode() if payload is not None else (b"" if method == "POST" else None)
        if payload is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, json.loads(raw) if raw else None

    yield types.SimpleNamespace(call=call, tmp=tmp_path, port=port)
    httpd.shutdown()
    httpd.server_close()


def make_pcap(folder: Path, name="site.pcap") -> Path:
    path = folder / name
    path.write_bytes(PCAP)
    return path


def test_the_browse_probe_says_whether_the_system_dialog_can_be_used(api, monkeypatch) -> None:
    assert api.call("GET", "/api/v1/local-files")[1]["nativeDialog"] is True
    monkeypatch.setattr(native_dialog, "available", lambda: False)
    assert api.call("GET", "/api/v1/local-files")[1]["nativeDialog"] is False


def test_the_chosen_file_is_checked_and_described(api, monkeypatch) -> None:
    target = make_pcap(api.tmp)
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: str(target))
    status, body = api.call("POST", "/api/v1/local-files/pick")
    assert status == 200 and body == {"kind": "capture", "path": str(target.resolve()), "filename": "site.pcap", "sizeBytes": len(PCAP)}


def test_cancelling_the_dialog_answers_cancelled(api, monkeypatch) -> None:
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: None)
    assert api.call("POST", "/api/v1/local-files/pick") == (200, {"cancelled": True})


def test_a_file_that_is_not_a_capture_is_refused_with_a_reason(api, monkeypatch) -> None:
    fake = api.tmp / "notes.pcap"
    fake.write_text("this is only text, long enough to pass the size check")
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: str(fake))
    status, body = api.call("POST", "/api/v1/local-files/pick")
    assert (status, body["error"]) == (400, "not_a_capture")


@pytest.mark.parametrize("error, status, code", [
    (native_dialog.NativeDialogUnavailable("cannot open display"), 501, "native_dialog_unavailable"),
    (native_dialog.NativeDialogBusy("A file dialog is already open."), 409, "native_dialog_busy"),
])
def test_dialog_problems_have_their_own_answers(api, monkeypatch, error, status, code) -> None:
    def fail(*a, **k):
        raise error

    monkeypatch.setattr(native_dialog, "pick_capture_file", fail)
    got_status, body = api.call("POST", "/api/v1/local-files/pick")
    assert (got_status, body["error"]) == (status, code) and body["message"]


def test_it_is_refused_where_the_dialog_would_appear_on_someone_elses_screen(api, monkeypatch) -> None:
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: pytest.fail("must not show a dialog"))
    monkeypatch.setattr(server, "_BOUND_TO_LOOPBACK", False)  # a shared server
    assert api.call("POST", "/api/v1/local-files/pick")[0] == 501
    assert api.call("GET", "/api/v1/local-files")[1]["nativeDialog"] is False
    monkeypatch.setattr(server, "_BOUND_TO_LOOPBACK", True)
    monkeypatch.setattr(server, "_LOCAL_FILES_FOLDERS", (api.tmp,))  # limited to allowed folders: the system dialog cannot be limited
    assert api.call("POST", "/api/v1/local-files/pick")[0] == 501
    monkeypatch.setattr(server, "_LOCAL_FILES_FOLDERS", ())
    monkeypatch.setattr(server, "_LOCAL_FILES_ENABLED", False)
    assert api.call("POST", "/api/v1/local-files/pick")[0] == 404


def test_sign_in_and_write_access_are_required(api, monkeypatch) -> None:
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: pytest.fail("must not show a dialog"))
    assert api.call("POST", "/api/v1/local-files/pick", token=None)[0] == 401
    assert api.call("POST", "/api/v1/local-files/pick", token="Bearer ro")[0] == 403


def test_the_browsers_preflight_for_the_pick_route_is_accepted(api) -> None:
    """The page is served from another port, so the browser asks first; without this answer the call fails silently."""
    connection = http.client.HTTPConnection("127.0.0.1", api.port, timeout=10)
    connection.request("OPTIONS", "/api/v1/local-files/pick", headers={
        "Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization",
    })
    response = connection.getresponse()
    response.read()
    assert response.status == 204
    assert response.getheader("Access-Control-Allow-Origin") == "http://127.0.0.1:5173" and "POST" in response.getheader("Access-Control-Allow-Methods")


# ---- saved reports ---------------------------------------------------------------------------------------------------------
def test_the_dialog_offers_captures_and_reports_and_can_be_limited_to_reports(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: "/usr/bin/zenity" if name == "zenity" else None)
    both = " ".join(native_dialog._command())
    only = " ".join(native_dialog._command(reports_only=True))
    assert "*.pcap *.pcapng *.json" in both and "eleVADR reports" in both
    assert "*.pcap" not in only and "*.json" in only and "saved eleVADR report" in only
    monkeypatch.setattr(native_dialog.shutil, "which", lambda name: "/usr/bin/kdialog" if name == "kdialog" else None)
    assert "*.json" in " ".join(native_dialog._command()) and "*.pcap" not in " ".join(native_dialog._command(reports_only=True))


def test_the_windows_filter_reaches_the_script_through_the_environment(has_dialog) -> None:
    seen: list = []
    native_dialog.pick_capture_file(run=fake_run(completed(0, "C:\\a.json"), seen=seen))
    assert seen[0][1]["env"]["ELEVADR_DIALOG_FILTER"] == native_dialog.WINDOWS_FILTER
    seen.clear()
    native_dialog.pick_capture_file(reports_only=True, run=fake_run(completed(0, "C:\\a.json"), seen=seen))
    assert seen[0][1]["env"]["ELEVADR_DIALOG_FILTER"] == native_dialog.WINDOWS_REPORT_FILTER
    assert seen[0][1]["env"]["ELEVADR_DIALOG_TITLE"] == native_dialog.REPORT_DIALOG_TITLE


def make_report(folder: Path, name="report.json", body='{"report_version": "2.0.0", "modules": {}}') -> Path:
    path = folder / name
    path.write_text(body, encoding="utf-8")
    return path


def test_a_chosen_report_is_described_as_one(api, monkeypatch) -> None:
    target = make_report(api.tmp)
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: str(target))
    status, body = api.call("POST", "/api/v1/local-files/pick")
    assert status == 200 and body["kind"] == "report" and body["filename"] == "report.json" and body["path"] == str(target.resolve())


def test_while_a_capture_is_processing_only_reports_are_asked_for_and_accepted(api, monkeypatch) -> None:
    asked: list = []
    capture = make_pcap(api.tmp)
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: (asked.append(k), str(capture))[1])
    status, body = api.call("POST", "/api/v1/local-files/pick", payload={"reportsOnly": True})
    assert asked == [{"reports_only": True}] and (status, body["error"]) == (400, "capture_in_progress")
    asked.clear()
    api.call("POST", "/api/v1/local-files/pick")
    assert asked == [{"reports_only": False}]


@pytest.mark.parametrize("name, content, code", [
    ("notes.txt", "hello", "unsupported_file"),
    ("broken.json", "[1, 2, 3]", "not_a_report"),
    ("empty.json", "", "not_a_report"),
])
def test_other_files_are_refused_with_a_reason(api, monkeypatch, name, content, code) -> None:
    target = api.tmp / name
    target.write_text(content)
    monkeypatch.setattr(native_dialog, "pick_capture_file", lambda *a, **k: str(target))
    status, body = api.call("POST", "/api/v1/local-files/pick")
    assert (status, body["error"]) == (400, code)


def test_a_saved_report_is_sent_exactly_as_it_is(api) -> None:
    text = json.dumps({"report_version": "2.0.0", "report_id": "r1", "modules": {"note": "ñ ü"}}, ensure_ascii=False)
    target = make_report(api.tmp, body=text)
    connection = http.client.HTTPConnection("127.0.0.1", api.port, timeout=10)
    connection.request("POST", "/api/v1/local-files/report", body=json.dumps({"path": str(target)}), headers={"Authorization": "Bearer a", "Content-Type": "application/json"})
    response = connection.getresponse()
    raw = response.read()
    assert response.status == 200 and response.getheader("Content-Type") == "application/json"
    assert raw.decode("utf-8") == text


def test_a_big_report_is_compressed_when_the_browser_accepts_it(api) -> None:
    import gzip

    text = json.dumps({"report_version": "2.0.0", "rows": [{"a": i, "b": "x" * 40} for i in range(5000)]})
    target = make_report(api.tmp, body=text)
    connection = http.client.HTTPConnection("127.0.0.1", api.port, timeout=10)
    connection.request("POST", "/api/v1/local-files/report", body=json.dumps({"path": str(target)}), headers={"Authorization": "Bearer a", "Accept-Encoding": "gzip"})
    response = connection.getresponse()
    raw = response.read()
    assert response.getheader("Content-Encoding") == "gzip" and len(raw) < len(text) / 3
    assert gzip.decompress(raw).decode() == text


@pytest.mark.parametrize("payload, code", [
    ({}, "path_required"), ({"path": "relative.json"}, "path_not_absolute"), ({"path": "{tmp}/gone.json"}, "not_found"),
    ({"path": "{tmp}/notes.txt"}, "not_a_report"), ({"path": "{tmp}/list.json"}, "not_a_report"), ({"path": "{tmp}/dir.json"}, "not_a_report"),
])
def test_a_report_that_cannot_be_opened_says_why(api, payload, code) -> None:
    (api.tmp / "notes.txt").write_text("x")
    (api.tmp / "list.json").write_text("[1]")
    (api.tmp / "dir.json").mkdir()
    payload = {key: value.replace("{tmp}", str(api.tmp)) for key, value in payload.items()}
    status, body = api.call("POST", "/api/v1/local-files/report", payload=payload)
    assert (status, body["error"]) == (400, code)


def test_a_report_over_the_size_limit_is_refused(api, monkeypatch) -> None:
    from backend.integration import local_files

    monkeypatch.setattr(local_files, "MAX_REPORT_BYTES", 50)
    target = make_report(api.tmp, body='{"padding": "' + "x" * 200 + '"}')
    status, body = api.call("POST", "/api/v1/local-files/report", payload={"path": str(target)})
    assert (status, body["error"]) == (400, "report_too_large") and "MB" in body["message"]


def test_reading_a_report_follows_the_same_rules_as_the_rest(api, monkeypatch) -> None:
    target = make_report(api.tmp)
    assert api.call("POST", "/api/v1/local-files/report", payload={"path": str(target)}, token=None)[0] == 401
    assert api.call("POST", "/api/v1/local-files/report", payload={"path": str(target)}, token="Bearer ro")[0] == 403
    monkeypatch.setattr(server, "_LOCAL_FILES_ENABLED", False)
    assert api.call("POST", "/api/v1/local-files/report", payload={"path": str(target)})[0] == 404


def test_on_a_shared_server_only_reports_in_the_allowed_folders_can_be_read(api, monkeypatch) -> None:
    allowed = api.tmp / "drop"
    allowed.mkdir()
    inside = make_report(allowed, "ok.json")
    outside = make_report(api.tmp, "secret.json")
    monkeypatch.setattr(server, "_LOCAL_FILES_FOLDERS", (allowed.resolve(),))
    assert api.call("POST", "/api/v1/local-files/report", payload={"path": str(inside)})[0] == 200
    status, body = api.call("POST", "/api/v1/local-files/report", payload={"path": str(outside)})
    assert (status, body["error"]) == (400, "outside_allowed_folders")
    status, body = api.call("POST", "/api/v1/local-files/report", payload={"path": str(allowed / ".." / "secret.json")})
    assert (status, body["error"]) == (400, "outside_allowed_folders")


def test_the_browsers_preflight_for_the_report_route_is_accepted(api) -> None:
    connection = http.client.HTTPConnection("127.0.0.1", api.port, timeout=10)
    connection.request("OPTIONS", "/api/v1/local-files/report", headers={"Origin": "http://127.0.0.1:5173", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"})
    response = connection.getresponse()
    response.read()
    assert response.status == 204 and response.getheader("Access-Control-Allow-Origin") == "http://127.0.0.1:5173"
