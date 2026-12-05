from __future__ import annotations

import types
from unittest.mock import patch

import pytest

from backend.auth import limits
from backend.auth.context_profile_store import MongoContextProfileStore
from backend.auth.limits import SavedItemLimitError, ensure_room, limit_from_env
from backend.auth.models import AuthPrincipal
from backend.auth.report_store import MongoReportStore
from backend.auth.topology_comparison_store import MongoTopologyComparisonStore
from backend.auth.topology_query_store import MongoTopologyQueryStore
from backend.integration import http_reference_server as server


class Cursor(list):
    def sort(self, *_args):
        return self

    def limit(self, count):
        return Cursor(self[:count])


class Collection:
    """In-memory stand-in. ``with_count=False`` models collections that only offer find()."""

    def __init__(self, with_count: bool = True) -> None:
        self.rows: list[dict] = []
        if with_count:
            self.count_documents = lambda query: len(self.find(query))

    def _match(self, row, query):
        return all(row.get(key) == value for key, value in query.items())

    def find(self, query):
        return Cursor([dict(row) for row in self.rows if self._match(row, query)])

    def find_one(self, query):
        return next((dict(row) for row in self.rows if self._match(row, query)), None)

    def update_one(self, query, update, upsert=False):
        row = next((r for r in self.rows if self._match(r, query)), None)
        if row is None:
            if not upsert:
                return
            row = dict(query)
            row.update(update.get("$setOnInsert", {}))
            self.rows.append(row)
        row.update(update.get("$set", {}))

    def delete_one(self, query):
        before = len(self.rows)
        self.rows = [row for row in self.rows if not self._match(row, query)]
        return types.SimpleNamespace(deleted_count=before - len(self.rows))


@pytest.fixture(params=[True, False], ids=["count_documents", "find_only"])
def with_count(request):
    return request.param


def _profile_store(with_count: bool) -> MongoContextProfileStore:
    store = MongoContextProfileStore(types.SimpleNamespace())
    store._profiles = Collection(with_count)
    return store


def _profile(index: int) -> dict:
    return {"id": f"p{index}", "name": f"Profile {index}", "schemaVersion": 3}


# ---- configuration -------------------------------------------------------------------------------------------

def test_limit_parsing(monkeypatch) -> None:
    name = "ELEVADR_MAX_SAVED_REPORTS"
    monkeypatch.delenv(name, raising=False)
    assert limit_from_env(name, 1000) == 1000
    for raw, expected in (("5", 5), (" 7 ", 7), ("0", 0), ("-3", 0), ("lots", 1000), ("", 1000)):
        monkeypatch.setenv(name, raw)
        assert limit_from_env(name, 1000) == expected, raw


def test_the_refusal_is_a_value_error_so_existing_handlers_report_it_as_a_400() -> None:
    assert issubclass(SavedItemLimitError, ValueError)


def test_ensure_room_message_is_actionable() -> None:
    collection = Collection()
    collection.rows = [{"owner_id": "u", "k": 1}]
    with pytest.raises(SavedItemLimitError, match="limit of 1 saved widgets. Delete some"):
        ensure_room(collection, {"owner_id": "u"}, {"owner_id": "u", "k": 2}, limit=1, label="widgets")


# ---- context profiles --------------------------------------------------------------------------------------------

def test_profiles_stop_at_the_limit_but_existing_ones_can_still_be_edited(monkeypatch, with_count) -> None:
    monkeypatch.setenv("ELEVADR_MAX_CONTEXT_PROFILES", "3")
    store = _profile_store(with_count)
    for index in range(3):
        store.save("alice", "alice", _profile(index))
    with pytest.raises(SavedItemLimitError, match="limit of 3 saved context profiles"):
        store.save("alice", "alice", _profile(99))
    assert store.save("alice", "alice", {**_profile(1), "name": "Renamed"})["name"] == "Renamed"
    assert len(store._profiles.rows) == 3
    store.save("bob", "bob", _profile(1))  # another account has its own allowance
    assert store.delete("alice", "p0") is True
    store.save("alice", "alice", _profile(99))  # room again after a delete


def test_zero_means_unlimited_and_the_default_is_100(monkeypatch) -> None:
    store = _profile_store(True)
    monkeypatch.setenv("ELEVADR_MAX_CONTEXT_PROFILES", "0")
    for index in range(150):
        store.save("alice", "alice", _profile(index))
    store = _profile_store(True)
    monkeypatch.delenv("ELEVADR_MAX_CONTEXT_PROFILES")
    for index in range(100):
        store.save("alice", "alice", _profile(index))
    with pytest.raises(SavedItemLimitError, match="limit of 100"):
        store.save("alice", "alice", _profile(100))


def test_an_oversized_profile_is_refused_and_a_large_one_is_not() -> None:
    store = _profile_store(True)
    store.save("alice", "alice", {**_profile(1), "assets": ["x" * 100] * 10_000})  # about 1 MB: fine
    with pytest.raises(SavedItemLimitError, match="8 MB"):
        store.save("alice", "alice", {**_profile(2), "blob": "x" * (limits.MAX_PROFILE_BYTES + 1)})
    assert [row["profile_id"] for row in store._profiles.rows] == ["p1"]


# ---- topology queries and comparisons ----------------------------------------------------------------------------------

def test_topology_queries_are_capped_at_what_the_list_view_shows(monkeypatch, with_count) -> None:
    monkeypatch.setenv("ELEVADR_MAX_TOPOLOGY_QUERIES", "2")
    store = MongoTopologyQueryStore(types.SimpleNamespace())
    store.collection = Collection(with_count)
    first = store.save("alice", {"name": "a", "query": {"type": "OT"}})
    store.save("alice", {"name": "b", "query": {"type": "IT"}})
    with pytest.raises(SavedItemLimitError, match="saved topology queries"):
        store.save("alice", {"name": "c", "query": {"service": "modbus"}})
    assert store.save("alice", {"id": first["id"], "name": "a2", "query": {"type": "OT"}})["name"] == "a2"
    assert store.save("bob", {"name": "b1", "query": {}})["name"] == "b1"


def test_topology_comparisons_are_capped_at_what_the_list_view_shows(monkeypatch, with_count) -> None:
    monkeypatch.setenv("ELEVADR_MAX_TOPOLOGY_COMPARISONS", "2")
    store = MongoTopologyComparisonStore(types.SimpleNamespace())
    store.collection = Collection(with_count)

    def payload(name, **extra):
        return {"name": name, "baselineId": "b1", "currentReportId": "c1", "filter": "New", "findingsOnly": False,
                "queryOnly": False, **extra}

    first = store.save("alice", payload("one"))
    store.save("alice", payload("two"))
    with pytest.raises(SavedItemLimitError, match="saved topology comparisons"):
        store.save("alice", payload("three"))
    assert store.save("alice", payload("one renamed", id=first["id"]))["name"] == "one renamed"


# ---- saved reports ---------------------------------------------------------------------------------------------------------

def _report_store(tmp_path) -> MongoReportStore:
    store = MongoReportStore(types.SimpleNamespace())
    store.root = tmp_path
    store._reports = Collection()
    return store


def _report(index: int) -> dict:
    return {"report_id": f"r{index}", "arch_insights": {"detector_findings": []}, "modules": {}}


def test_reports_stop_at_the_limit_without_leaving_files_behind(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_MAX_SAVED_REPORTS", "2")
    store = _report_store(tmp_path)
    store.save("alice", "alice", _report(1), "a.pcap")
    store.save("alice", "alice", _report(2), "b.pcap")
    with pytest.raises(SavedItemLimitError, match="saved reports"):
        store.save("alice", "alice", _report(3), "c.pcap")
    assert sorted(p.name for p in (tmp_path / "users" / "alice" / "reports").glob("*.json")) == ["r1.json", "r2.json"]
    store.save("alice", "alice", _report(2), "b-again.pcap")  # re-saving an existing report is not "new"
    store.save("bob", "bob", _report(3), "c.pcap")


def test_capacity_can_be_checked_before_any_work_starts(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_MAX_SAVED_REPORTS", "1")
    store = _report_store(tmp_path)
    store.check_capacity("alice")
    store.save("alice", "alice", _report(1), "a.pcap")
    with pytest.raises(SavedItemLimitError):
        store.check_capacity("alice")
    store.check_capacity("bob")


def test_oversized_notes_are_refused(tmp_path) -> None:
    store = _report_store(tmp_path)
    store.save("alice", "alice", _report(1), "a.pcap")
    assert store.update_notes("alice", "r1", {"s": "note"}, {}, {}) is not None
    with pytest.raises(SavedItemLimitError, match="2 MB"):
        store.update_notes("alice", "r1", {"s": "x" * (limits.MAX_NOTES_BYTES + 1)}, {}, {})


# ---- the request handler and the background job ------------------------------------------------------------------------------------

class FullReports:
    def check_capacity(self, owner_id):
        raise SavedItemLimitError("You have reached the limit of 1 saved reports. Delete some before saving more.")


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple] = []

    def save_bytes(self, *args, **kwargs):
        self.calls.append(("save_bytes", args))
        return {"captureId": "c1"}

    def path_for_owner(self, *args):
        self.calls.append(("path_for_owner", args))
        return None

    def get(self, *args):
        self.calls.append(("get", args))
        return None


def _handler(path, principal):
    handler = object.__new__(server.Handler)
    handler.path = path
    handler.headers = {}
    handler._require_authenticated_request = lambda: True
    handler._require_write_access = lambda: True
    handler._current_principal = lambda: principal
    handler._multipart = lambda: (b"PCAP", "a.pcap", {"schemaVersion": 3}, None, None, None)
    responses: list[tuple[int, dict]] = []
    handler._json = lambda status, payload, extra_headers=None: responses.append((status, payload))
    return handler, responses


ALICE = AuthPrincipal("alice-id", "alice", True, "analyst")


def test_a_user_at_the_cap_is_told_before_the_pcap_is_stored_or_a_job_starts(monkeypatch) -> None:
    captures, started = Recorder(), []
    monkeypatch.setattr(server, "_REPORT_STORE", FullReports())
    monkeypatch.setattr(server, "_CAPTURE_STORE", captures)
    monkeypatch.setattr(server, "_run_analysis_job", lambda *a, **k: started.append(a))
    handler, responses = _handler(server.PCAP_PATH, ALICE)
    handler.do_POST()
    status, payload = responses[-1]
    assert status == 409 and payload["error"] == "saved_report_limit_reached" and "Delete some" in payload["message"]
    assert captures.calls == [] and started == []


def test_re_analysing_a_retained_capture_is_checked_too(monkeypatch) -> None:
    captures = Recorder()
    monkeypatch.setattr(server, "_REPORT_STORE", FullReports())
    monkeypatch.setattr(server, "_CAPTURE_STORE", captures)
    handler, responses = _handler(f"{server.CAPTURES_PATH}/abc/analyze", ALICE)
    handler.do_POST()
    assert responses[-1][0] == 409 and captures.calls == []


def test_the_check_does_not_get_in_the_way_when_there_is_nothing_to_check(monkeypatch) -> None:
    handler, responses = _handler(server.PCAP_PATH, ALICE)
    monkeypatch.setattr(server, "_REPORT_STORE", None)
    assert handler._saved_report_capacity_ok() is True
    monkeypatch.setattr(server, "_REPORT_STORE", FullReports())
    anonymous = AuthPrincipal(None, "anonymous", False, "anonymous")
    handler._current_principal = lambda: anonymous
    assert handler._saved_report_capacity_ok() is True and responses == []


def test_a_race_to_the_cap_still_delivers_the_finished_report(tmp_path, monkeypatch) -> None:
    class RacedStore:
        def save(self, *args, **kwargs):
            raise SavedItemLimitError("You have reached the limit of 1 saved reports. Delete some before saving more.")

    monkeypatch.setattr(server, "_REPORT_STORE", RacedStore())
    report = {"report_id": "r9", "executive_summary": {}, "modules": {}, "arch_insights": {}}
    temp_pcap = tmp_path / "upload.pcap"  # the job deletes its temporary upload when it finishes
    temp_pcap.write_bytes(b"x")
    server._ANALYSIS_JOBS["job-race"] = {"jobId": "job-race", "ownerId": "alice-id", "status": "queued", "stage": "queued"}
    try:
        with patch.object(server, "analyze_pcap_to_report", return_value=report):
            server._run_analysis_job("job-race", temp_pcap, "a.pcap", {"schemaVersion": 3}, None, None, "alice-id", "alice")
        job = server._analysis_job_snapshot("job-race")
        assert job["status"] == "completed" and job["result"]["report_id"] == "r9"
        assert "It was not saved" in job["message"] and "limit of 1" in job["message"]
    finally:
        server._ANALYSIS_JOBS.pop("job-race", None)
