"""Choosing a capture from this computer's folders instead of uploading it."""

from __future__ import annotations

import glob
import http.client
import json
import os
import struct
import threading
import time
import types
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from backend.auth.models import AuthPrincipal
from backend.integration import http_reference_server as server
from backend.integration import local_files
from backend.integration.job_pool import JobPool
from backend.integration.local_files import (
    LocalFileError,
    is_within,
    link_or_copy,
    list_directory,
    list_roots,
    local_files_enabled,
    normalize_path,
    parse_allowed_folders,
    validate_capture,
)

PCAP_HEADER = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
PCAPNG_HEADER = bytes.fromhex("0a0d0d0a") + b"\x1c\x00\x00\x00" + b"\x4d\x3c\x2b\x1a" + b"\x00" * 16


def make_pcap(path: Path, extra: int = 100) -> Path:
    path.write_bytes(PCAP_HEADER + b"\x00" * extra)
    return path


# ---- the rules for a path ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("setting, loopback, expected", [
    (None, True, True), ("auto", True, True), ("", True, True), (None, False, False), ("auto", False, False),
    ("on", False, True), ("ON", False, True), ("1", False, True), ("off", True, False), ("false", True, False), ("0", True, False),
])
def test_the_feature_is_on_by_default_only_when_the_backend_listens_on_this_computer_only(setting, loopback, expected) -> None:
    assert local_files_enabled(setting, loopback) is expected


@pytest.mark.parametrize("bad, code", [
    (None, "path_required"), ("", "path_required"), ("   ", "path_required"), (5, "path_required"),
    ("C:\\a\x00b.pcap", "path_invalid"), ("x" * 2000, "path_invalid"),
    ("\\\\server\\share\\a.pcap", "network_path"), ("//server/share/a.pcap", "network_path"),
    ("captures/a.pcap", "path_not_absolute"), ("a.pcap", "path_not_absolute"), ("..", "path_not_absolute"),
])
def test_paths_that_cannot_be_used_are_refused_with_a_reason(bad, code) -> None:
    with pytest.raises(LocalFileError) as caught:
        normalize_path(bad)
    assert caught.value.code == code and str(caught.value)


def test_a_path_is_used_exactly_as_given_with_no_variable_expansion(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("SECRET_DIR", str(tmp_path))
    with pytest.raises(LocalFileError) as caught:
        list_directory("%SECRET_DIR%" if os.name == "nt" else "$SECRET_DIR")
    assert caught.value.code in {"path_not_absolute", "not_found"}


# ---- listing -----------------------------------------------------------------------------------------------------
def test_a_listing_shows_folders_first_then_captures_and_reports_and_nothing_else(tmp_path: Path) -> None:
    (tmp_path / "zeta").mkdir()
    (tmp_path / "Alpha").mkdir()
    make_pcap(tmp_path / "b.pcap")
    make_pcap(tmp_path / "A.PCAPNG")
    (tmp_path / "notes.txt").write_text("x")
    (tmp_path / "report.json").write_text("{}")
    listing = list_directory(str(tmp_path))
    assert [(e["name"], e["kind"]) for e in listing["entries"]] == [("Alpha", "folder"), ("zeta", "folder"), ("A.PCAPNG", "capture"), ("b.pcap", "capture"), ("report.json", "report")]
    assert listing["path"] == str(tmp_path.resolve()) and listing["parent"] == str(tmp_path.resolve().parent) and listing["truncated"] is False
    assert [e["sizeBytes"] for e in listing["entries"] if e["kind"] != "folder"] == [(tmp_path / "A.PCAPNG").stat().st_size, (tmp_path / "b.pcap").stat().st_size, (tmp_path / "report.json").stat().st_size]


@pytest.mark.skipif(os.name == "nt", reason="dot-files are not hidden on Windows")
def test_hidden_entries_are_not_listed(tmp_path: Path) -> None:
    (tmp_path / ".hidden").mkdir()
    make_pcap(tmp_path / ".secret.pcap")
    make_pcap(tmp_path / "shown.pcap")
    assert [e["name"] for e in list_directory(str(tmp_path))["entries"]] == ["shown.pcap"]


def test_a_very_large_folder_is_cut_off_and_says_so(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(local_files, "MAX_LISTED_ENTRIES", 5)
    for index in range(12):
        make_pcap(tmp_path / f"c{index:02d}.pcap")
    listing = list_directory(str(tmp_path))
    assert len(listing["entries"]) == 5 and listing["truncated"] is True


def test_the_top_of_the_file_system_has_no_parent(tmp_path: Path) -> None:
    root = Path(tmp_path.resolve().anchor)
    assert list_directory(str(root))["parent"] is None


def test_listing_problems_are_reported_in_plain_words(tmp_path: Path, monkeypatch) -> None:
    for target, code in ((tmp_path / "missing", "not_found"), (make_pcap(tmp_path / "a.pcap"), "not_a_folder")):
        with pytest.raises(LocalFileError) as caught:
            list_directory(str(target))
        assert caught.value.code == code

    def deny(_path):
        raise PermissionError

    monkeypatch.setattr(local_files.os, "scandir", deny)
    with pytest.raises(LocalFileError) as caught:
        list_directory(str(tmp_path))
    assert caught.value.code == "permission_denied"


def test_roots_start_with_the_users_own_folders() -> None:
    roots = list_roots()
    assert roots and all({"name", "path"} <= set(root) for root in roots)
    assert roots[0]["name"] == "Home" and Path(roots[0]["path"]) == Path.home()


# ---- choosing a file ---------------------------------------------------------------------------------------------
def test_a_real_capture_is_accepted(tmp_path: Path) -> None:
    chosen = validate_capture(str(make_pcap(tmp_path / "site.pcap", 500)))
    assert chosen.filename == "site.pcap" and chosen.size_bytes == len(PCAP_HEADER) + 500 and chosen.path == (tmp_path / "site.pcap").resolve()
    (tmp_path / "ng.PCAPNG").write_bytes(PCAPNG_HEADER)
    assert validate_capture(str(tmp_path / "ng.PCAPNG")).filename == "ng.PCAPNG"
    for magic in ("d4c3b2a1", "a1b23c4d", "4d3cb2a1"):  # the other byte orders and nanosecond captures
        (tmp_path / f"{magic}.pcap").write_bytes(bytes.fromhex(magic) + b"\x00" * 40)
        assert validate_capture(str(tmp_path / f"{magic}.pcap"))


@pytest.mark.parametrize("name, content, code", [
    ("notes.txt", PCAP_HEADER + b"\x00" * 50, "not_a_capture"),   # wrong name even though the bytes are fine
    ("fake.pcap", b"This is a text file, not a capture at all.", "not_a_capture"),  # right name, wrong content
    ("tiny.pcap", b"\xd4\xc3\xb2\xa1", "not_a_capture"),
    ("empty.pcap", b"", "not_a_capture"),
])
def test_a_file_that_is_not_a_capture_is_refused(tmp_path: Path, name, content, code) -> None:
    (tmp_path / name).write_bytes(content)
    with pytest.raises(LocalFileError) as caught:
        validate_capture(str(tmp_path / name))
    assert caught.value.code == code


def test_a_folder_named_like_a_capture_or_a_missing_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "dir.pcap").mkdir()
    for target, code in ((tmp_path / "dir.pcap", "not_a_capture"), (tmp_path / "gone.pcap", "not_found")):
        with pytest.raises(LocalFileError) as caught:
            validate_capture(str(target))
        assert caught.value.code == code


def test_a_link_is_used_when_possible_and_a_copy_when_not(tmp_path: Path, monkeypatch) -> None:
    source = make_pcap(tmp_path / "src.pcap", 1000)
    assert link_or_copy(source, tmp_path / "linked.pcap") == "linked"
    assert (tmp_path / "linked.pcap").read_bytes() == source.read_bytes()

    def cannot_link(_a, _b):
        raise OSError("cross-device link")

    monkeypatch.setattr(local_files.os, "link", cannot_link)
    assert link_or_copy(source, tmp_path / "copied.pcap") == "copied"
    assert (tmp_path / "copied.pcap").read_bytes() == source.read_bytes()
    (tmp_path / "linked.pcap").unlink()
    assert source.exists(), "removing the link must leave the original alone"


# ---- the web routes ----------------------------------------------------------------------------------------------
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
    jobs_root = tmp_path / "tmp"
    jobs_root.mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(jobs_root))
    audits: list[dict] = []
    ran: list[dict] = []

    def fake_discovery(job_id, temp_path, filename, owner=None, username=None):
        path = Path(temp_path)
        ran.append({"job": job_id, "filename": filename, "exists": path.exists(), "content": path.read_bytes() if path.exists() else None, "owner": owner})
        server._cleanup_upload(path)

    monkeypatch.setattr(server, "_AUTH_SERVICE", _Auth())
    monkeypatch.setattr(server, "_AUDIT_STORE", types.SimpleNamespace(record=lambda **kw: audits.append(kw)))
    monkeypatch.setattr(server, "_CAPTURE_STORE", None)
    monkeypatch.setattr(server, "_run_discovery_job", fake_discovery)
    monkeypatch.setattr(server, "_JOB_POOL", JobPool(workers=1, queue_size=1, per_user=0))
    monkeypatch.setattr(server, "_LOCAL_FILES_ENABLED", True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]

    def call(method, path, payload=None, token="Bearer a"):
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Authorization": token} if token else {}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, json.loads(raw) if raw else None

    def settle():
        for _ in range(100):
            stats = server._JOB_POOL.stats()
            if not glob.glob(str(jobs_root / "elevadr-job-*")) and not stats["running"] and not stats["waiting"]:
                return True
            time.sleep(0.05)
        return False

    yield types.SimpleNamespace(call=call, audits=audits, ran=ran, tmp=tmp_path, jobs_root=jobs_root, settle=settle)
    httpd.shutdown()
    httpd.server_close()


def test_it_is_off_unless_enabled(api, monkeypatch) -> None:
    monkeypatch.setattr(server, "_LOCAL_FILES_ENABLED", False)
    status, body = api.call("GET", "/api/v1/local-files")
    assert (status, body["error"]) == (404, "local_files_disabled")
    status, body = api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": str(make_pcap(api.tmp / "a.pcap"))})
    assert (status, body["error"]) == (404, "local_files_disabled") and not api.ran


def test_sign_in_and_write_access_are_required(api) -> None:
    target = str(make_pcap(api.tmp / "a.pcap"))
    assert api.call("GET", "/api/v1/local-files", token=None)[0] == 401
    assert api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": target}, token=None)[0] == 401
    assert api.call("GET", "/api/v1/local-files", token="Bearer ro")[0] == 403
    assert api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": target}, token="Bearer ro")[0] == 403
    assert not api.ran


def test_browsing_starts_at_the_roots_then_lists_folders(api) -> None:
    status, body = api.call("GET", "/api/v1/local-files")
    assert status == 200 and body["enabled"] is True and body["roots"] and body["path"] is None
    (api.tmp / "caps").mkdir()
    make_pcap(api.tmp / "caps" / "x.pcap")
    from urllib.parse import quote

    status, body = api.call("GET", "/api/v1/local-files?path=" + quote(str(api.tmp / "caps")))
    assert status == 200 and [e["name"] for e in body["entries"]] == ["x.pcap"] and body["roots"] == []


def test_a_bad_path_gets_a_reason_not_a_server_error(api) -> None:
    from urllib.parse import quote

    for path, code in (("relative/dir", "path_not_absolute"), ("\\\\evil\\share", "network_path"), (str(api.tmp / "nope"), "not_found")):
        status, body = api.call("GET", "/api/v1/local-files?path=" + quote(path))
        assert (status, body["error"]) == (400, code)


def test_a_chosen_capture_starts_a_job_from_a_link_and_the_original_is_untouched(api) -> None:
    original = make_pcap(api.tmp / "plant.pcap", 4000)
    before = original.read_bytes()
    status, body = api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": str(original)})
    assert status == 202 and body["sourceFilename"] == "plant.pcap" and body["sizeBytes"] == len(before)
    assert body["statusUrl"] == f"/api/v1/pcap-context-discovery/{body['jobId']}"
    assert api.settle()
    assert len(api.ran) == 1 and api.ran[0]["exists"] and api.ran[0]["content"] == before and api.ran[0]["filename"] == "plant.pcap"
    assert api.ran[0]["owner"] == "alice-id"
    assert original.exists() and original.read_bytes() == before, "the job's own copy was deleted, not the capture"
    start = [a for a in api.audits if a.get("action") == "pcap.discovery.start"]
    assert start and start[0]["metadata"]["source"] == "local-file" and start[0]["metadata"]["path"] == str(original.resolve())


def test_a_file_that_is_not_a_capture_starts_nothing_and_leaves_nothing_behind(api) -> None:
    fake = api.tmp / "fake.pcap"
    fake.write_text("not a capture, just text that is long enough to pass the size check")
    status, body = api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": str(fake)})
    assert (status, body["error"]) == (400, "not_a_capture")
    for payload in ({}, {"path": ""}, {"path": 7}, {"path": "relative.pcap"}, {"path": "\\\\h\\s\\a.pcap"}, {"path": str(api.tmp / "missing.pcap")}):
        assert api.call("POST", "/api/v1/pcap-context-discovery/local", payload)[0] == 400
    assert api.call("POST", "/api/v1/pcap-context-discovery/local", ["not", "an", "object"])[0] == 400
    assert not api.ran and api.settle() and not glob.glob(str(api.jobs_root / "elevadr-job-*"))


def test_a_capture_that_cannot_be_prepared_fails_the_job_clearly(api, monkeypatch) -> None:
    monkeypatch.setattr(server, "_run_discovery_job", lambda *a, **k: pytest.fail("must not run"))

    def broken(_source, _destination):
        raise OSError("disk full")

    monkeypatch.setattr(server, "link_or_copy", broken)
    status, body = api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": str(make_pcap(api.tmp / "a.pcap"))})
    assert status == 202
    assert api.settle()
    job = server._job_snapshot(body["jobId"])
    assert job["status"] == "failed" and job["error"] == "local_file_unreadable" and "could not be read" in job["message"]
    assert "disk full" not in job["message"], "system error text must not leak into the message"


# ---- an administrator's list of allowed folders ------------------------------------------------------------------
@pytest.fixture
def drop(tmp_path: Path):
    """An allowed 'drop' folder with a capture in it, and a forbidden folder next to it."""
    allowed = tmp_path / "drop"
    (allowed / "siteA").mkdir(parents=True)
    forbidden = tmp_path / "private"
    forbidden.mkdir()
    make_pcap(allowed / "top.pcap")
    make_pcap(allowed / "siteA" / "deep.pcap")
    make_pcap(forbidden / "secret.pcap")
    return types.SimpleNamespace(allowed=allowed.resolve(), forbidden=forbidden.resolve(), folders=(allowed.resolve(),), root=tmp_path.resolve())


def test_the_setting_accepts_several_folders_new_lines_and_quotes(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b b"
    joined = os.pathsep.join([str(a), f'"{b}"', str(a)])
    assert parse_allowed_folders(joined) == (a.resolve(), b.resolve())  # quotes removed, duplicates dropped
    assert parse_allowed_folders(f"{a}\n{b}\n") == (a.resolve(), b.resolve())
    assert parse_allowed_folders(None) == parse_allowed_folders("") == parse_allowed_folders("  \n ") == ()
    with pytest.raises(ValueError, match="full paths"):
        parse_allowed_folders("captures")


def test_a_folder_that_does_not_exist_yet_is_kept_but_not_offered(tmp_path: Path) -> None:
    later = tmp_path / "mounted-later"
    folders = parse_allowed_folders(str(later))
    assert folders == (later.resolve(),) and list_roots(folders) == []
    later.mkdir()
    assert [r["path"] for r in list_roots(folders)] == [str(later.resolve())]


def test_with_a_list_the_feature_is_on_even_when_the_backend_is_not_local() -> None:
    folders = (Path("/srv/drop"),)
    assert local_files_enabled(None, False, folders) is True
    assert local_files_enabled("auto", False, folders) is True
    assert local_files_enabled("off", True, folders) is False, "off always wins"
    assert local_files_enabled(None, False, ()) is False


def test_a_similarly_named_sibling_is_not_inside_the_allowed_folder(drop) -> None:
    assert is_within(drop.allowed, drop.folders) and is_within(drop.allowed / "siteA" / "x", drop.folders)
    sibling = drop.root / (drop.allowed.name + "-old")
    assert not is_within(sibling, drop.folders) and not is_within(drop.root, drop.folders) and not is_within(drop.forbidden, drop.folders)
    assert is_within(Path("/anything"), (Path("/"),))


@pytest.mark.skipif(os.name != "nt", reason="drive letters are case-insensitive only on Windows")
def test_windows_paths_are_compared_ignoring_case() -> None:
    assert is_within(Path("C:/Captures/Site"), (Path("c:/captures"),))


def test_the_roots_are_the_allowed_folders_and_nothing_else(drop) -> None:
    assert list_roots(drop.folders) == [{"name": "drop", "path": str(drop.allowed)}]


def test_browsing_stays_inside_and_up_stops_at_the_allowed_folder(drop) -> None:
    top = list_directory(str(drop.allowed), drop.folders)
    assert top["parent"] is None and [e["name"] for e in top["entries"]] == ["siteA", "top.pcap"]
    inner = list_directory(str(drop.allowed / "siteA"), drop.folders)
    assert inner["parent"] == str(drop.allowed) and [e["name"] for e in inner["entries"]] == ["deep.pcap"]


@pytest.mark.parametrize("where", ["forbidden", "root", "dotdot", "sibling"])
def test_nothing_outside_the_allowed_folders_can_be_listed(drop, where) -> None:
    target = {
        "forbidden": drop.forbidden,
        "root": drop.root,
        "dotdot": drop.allowed / ".." / "private",  # leaves the folder by going up, then down
        "sibling": drop.root / (drop.allowed.name + "-old"),
    }[where]
    if where == "sibling":
        target.mkdir()
    with pytest.raises(LocalFileError) as caught:
        list_directory(str(target), drop.folders)
    assert caught.value.code == "outside_allowed_folders"


@pytest.mark.parametrize("where", ["forbidden", "dotdot"])
def test_nothing_outside_the_allowed_folders_can_be_opened(drop, where) -> None:
    target = drop.forbidden / "secret.pcap" if where == "forbidden" else drop.allowed / ".." / "private" / "secret.pcap"
    with pytest.raises(LocalFileError) as caught:
        validate_capture(str(target), drop.folders)
    assert caught.value.code == "outside_allowed_folders"
    assert validate_capture(str(drop.allowed / "siteA" / "deep.pcap"), drop.folders).filename == "deep.pcap"
    assert validate_capture(str(drop.forbidden / "secret.pcap")).filename == "secret.pcap", "no list means any folder"


@pytest.mark.skipif(os.name == "nt", reason="symbolic links need extra privileges on Windows")
def test_a_link_inside_an_allowed_folder_cannot_lead_out_of_it(drop) -> None:
    (drop.allowed / "escape").symlink_to(drop.forbidden, target_is_directory=True)
    (drop.allowed / "leak.pcap").symlink_to(drop.forbidden / "secret.pcap")
    (drop.allowed / "fine.pcap").symlink_to(drop.allowed / "top.pcap")
    names = [e["name"] for e in list_directory(str(drop.allowed), drop.folders)["entries"]]
    assert "escape" not in names and "leak.pcap" not in names and "fine.pcap" in names
    for target in (drop.allowed / "escape", drop.allowed / "escape" / "secret.pcap", drop.allowed / "leak.pcap"):
        with pytest.raises(LocalFileError) as caught:
            (list_directory if target.name == "escape" else validate_capture)(str(target), drop.folders)
        assert caught.value.code == "outside_allowed_folders"


def test_a_network_share_is_only_accepted_when_an_administrator_listed_folders() -> None:
    with pytest.raises(LocalFileError) as caught:
        normalize_path("\\\\fileserver\\captures\\a.pcap")
    assert caught.value.code == "network_path"
    assert str(normalize_path("\\\\fileserver\\captures\\a.pcap", allow_network=True)).endswith("a.pcap")
    assert parse_allowed_folders("\\\\fileserver\\captures")  # the administrator may list a share


def test_server_routes_in_allow_list_mode(api, drop, monkeypatch) -> None:
    from urllib.parse import quote

    monkeypatch.setattr(server, "_LOCAL_FILES_FOLDERS", drop.folders)
    status, body = api.call("GET", "/api/v1/local-files")
    assert status == 200 and body["scope"] == "allowed" and [r["path"] for r in body["roots"]] == [str(drop.allowed)]

    status, body = api.call("GET", "/api/v1/local-files?path=" + quote(str(drop.allowed)))
    assert status == 200 and body["scope"] == "allowed" and body["parent"] is None

    for outside in (drop.forbidden, drop.root, drop.allowed / ".." / "private"):
        status, body = api.call("GET", "/api/v1/local-files?path=" + quote(str(outside)))
        assert (status, body["error"]) == (400, "outside_allowed_folders")

    status, body = api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": str(drop.forbidden / "secret.pcap")})
    assert (status, body["error"]) == (400, "outside_allowed_folders") and not api.ran

    status, body = api.call("POST", "/api/v1/pcap-context-discovery/local", {"path": str(drop.allowed / "siteA" / "deep.pcap")})
    assert status == 202 and body["sourceFilename"] == "deep.pcap"
    assert api.settle() and len(api.ran) == 1
    assert (drop.allowed / "siteA" / "deep.pcap").exists()


def test_server_scope_is_anywhere_without_a_list(api) -> None:
    status, body = api.call("GET", "/api/v1/local-files")
    assert status == 200 and body["scope"] == "anywhere"


def test_health_tells_the_web_interface_the_upload_limit(monkeypatch) -> None:
    monkeypatch.setattr(server, "MAX_PCAP_UPLOAD_BYTES", 300 * 1024 * 1024)
    assert server.health_payload()["limits"] == {"maxPcapUploadBytes": 300 * 1024 * 1024}
    assert "limits" not in server.public_health_payload(), "the signed-out answer stays minimal"


# ---- saved reports ---------------------------------------------------------------------------------------------------
from backend.integration.local_files import kind_of, validate_report_file  # noqa: E402


@pytest.mark.parametrize("name, kind", [("a.pcap", "capture"), ("A.PCAPNG", "capture"), ("report.json", "report"), ("R.JSON", "report"), ("notes.txt", None), ("a.pcap.txt", None)])
def test_files_are_told_apart_by_name(name, kind) -> None:
    assert kind_of(name) == kind


def test_a_report_is_accepted_when_it_starts_like_a_json_object(tmp_path: Path) -> None:
    for name, body in (("plain.json", '{"a": 1}'), ("spaced.json", '  \n\t{"a": 1}'), ("bom.json", "\ufeff" + '{"a": 1}')):
        (tmp_path / name).write_text(body, encoding="utf-8")
        chosen = validate_report_file(str(tmp_path / name))
        assert chosen.filename == name and chosen.size_bytes > 2


@pytest.mark.parametrize("name, body, code", [
    ("list.json", "[1, 2]", "not_a_report"), ("text.json", "hello", "not_a_report"), ("one.json", "{", "not_a_report"),
    ("empty.json", "", "not_a_report"), ("notes.txt", "{}", "not_a_report"),
])
def test_other_content_is_refused(tmp_path: Path, name, body, code) -> None:
    (tmp_path / name).write_text(body)
    with pytest.raises(LocalFileError) as caught:
        validate_report_file(str(tmp_path / name))
    assert caught.value.code == code


def test_a_missing_report_a_folder_and_a_huge_report_are_refused(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "dir.json").mkdir()
    for target, code in ((tmp_path / "gone.json", "not_found"), (tmp_path / "dir.json", "not_a_report")):
        with pytest.raises(LocalFileError) as caught:
            validate_report_file(str(target))
        assert caught.value.code == code
    monkeypatch.setattr(local_files, "MAX_REPORT_BYTES", 10)
    (tmp_path / "big.json").write_text('{"x": "' + "y" * 50 + '"}')
    with pytest.raises(LocalFileError) as caught:
        validate_report_file(str(tmp_path / "big.json"))
    assert caught.value.code == "report_too_large"


def test_a_report_outside_the_allowed_folders_is_refused(tmp_path: Path) -> None:
    allowed, other = tmp_path / "drop", tmp_path / "private"
    allowed.mkdir()
    other.mkdir()
    (allowed / "ok.json").write_text("{}")
    (other / "no.json").write_text("{}")
    folders = (allowed.resolve(),)
    assert validate_report_file(str(allowed / "ok.json"), folders).filename == "ok.json"
    with pytest.raises(LocalFileError) as caught:
        validate_report_file(str(other / "no.json"), folders)
    assert caught.value.code == "outside_allowed_folders"
