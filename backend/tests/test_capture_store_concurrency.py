from __future__ import annotations

import threading
import time

from backend.auth.capture_store import MongoCaptureStore, StorageQuotaExceeded


class Cursor(list):
    def sort(self, *a):
        return self

    def limit(self, n):
        return Cursor(self[:n])


class Collection:
    """In-memory stand-in. ``find`` is slowed so that unsynchronized callers interleave."""

    def __init__(self, find_delay: float = 0.0) -> None:
        self.rows: list[dict] = []
        self.find_delay = find_delay
        self.on_insert = None

    def _match(self, row, query):
        return all(row.get(key) == value for key, value in query.items())

    def find_one(self, query):
        return next((row for row in self.rows if self._match(row, query)), None)

    def insert_one(self, doc):
        if self.on_insert:
            self.on_insert()
        doc = dict(doc)
        doc["_id"] = len(self.rows) + 1
        self.rows.append(doc)

    def update_one(self, query, update, **_kwargs):
        row = self.find_one(query)
        if row:
            row.update(update.get("$set", {}))

    def find(self, query):
        if self.find_delay:
            time.sleep(self.find_delay)
        return Cursor([row for row in self.rows if self._match(row, query)])

    def delete_one(self, query):
        self.rows = [row for row in self.rows if not self._match(row, query)]


class Config:
    mongodb_uri = "mongodb://unused"
    mongodb_database = "elevadr"
    pcap_retention_days = 0
    pcap_storage_limit_bytes = 10


def _store(tmp_path, collection) -> MongoCaptureStore:
    store = MongoCaptureStore(Config())
    store.root = tmp_path
    store._captures = collection
    return store


def _run_together(*jobs):
    results: list = [None] * len(jobs)
    barrier = threading.Barrier(len(jobs))

    def runner(index, job):
        barrier.wait()
        try:
            results[index] = ("ok", job())
        except Exception as exc:  # noqa: BLE001 - the outcome is what the test inspects
            results[index] = ("error", exc)

    threads = [threading.Thread(target=runner, args=(i, job)) for i, job in enumerate(jobs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    return results


def test_two_simultaneous_uploads_cannot_both_pass_the_same_quota_check(tmp_path) -> None:
    collection = Collection(find_delay=0.05)  # widens the window between "check" and "insert"
    store = _store(tmp_path, collection)
    outcomes = _run_together(
        lambda: store.save_bytes("u", "user", "a.pcap", b"aaaaaa"),   # 6 bytes each, limit is 10
        lambda: store.save_bytes("u", "user", "b.pcap", b"bbbbbb"),
    )
    kinds = sorted(kind for kind, _ in outcomes)
    assert kinds == ["error", "ok"], outcomes
    assert any(isinstance(value, StorageQuotaExceeded) for kind, value in outcomes if kind == "error")
    assert sum(row["size_bytes"] for row in collection.rows) <= Config.pcap_storage_limit_bytes
    assert len(list((tmp_path / "users" / "u" / "pcaps").glob("*.pcap"))) == 1


def test_the_same_file_uploaded_twice_at_once_is_stored_once(tmp_path) -> None:
    collection = Collection(find_delay=0.05)
    store = _store(tmp_path, collection)
    outcomes = _run_together(
        lambda: store.save_bytes("u", "user", "a.pcap", b"same"),
        lambda: store.save_bytes("u", "user", "a.pcap", b"same"),
    )
    assert [kind for kind, _ in outcomes] == ["ok", "ok"]
    assert outcomes[0][1]["captureId"] == outcomes[1][1]["captureId"]
    assert len(collection.rows) == 1


def test_orphan_cleanup_cannot_delete_a_capture_that_is_still_being_saved(tmp_path) -> None:
    """The file exists on disk a moment before its database record does; cleanup must wait for it."""
    collection = Collection()
    store = _store(tmp_path, collection)
    file_written, release = threading.Event(), threading.Event()

    def pause_before_the_record_exists():
        file_written.set()
        assert release.wait(10)

    collection.on_insert = pause_before_the_record_exists
    saved: dict = {}
    cleaned: dict = {}
    uploader = threading.Thread(target=lambda: saved.update(store.save_bytes("u", "user", "a.pcap", b"1234")))
    uploader.start()
    assert file_written.wait(10), "the upload should have written its file by now"

    cleaner = threading.Thread(target=lambda: cleaned.update(store.remove_orphans()))
    cleaner.start()
    time.sleep(0.4)
    assert cleaner.is_alive(), "cleanup must wait while a save is in flight"

    release.set()
    uploader.join(10)
    cleaner.join(10)
    assert cleaned == {"orphanFiles": 0, "bytesFreed": 0}
    path = store.path_for_owner("u", saved["captureId"])
    assert path is not None and path.read_bytes() == b"1234"


def test_real_orphans_are_still_removed(tmp_path) -> None:
    store = _store(tmp_path, Collection())
    store.save_bytes("u", "user", "a.pcap", b"1234")
    orphan = tmp_path / "users" / "u" / "pcaps" / "stray.pcap"
    orphan.write_bytes(b"stray")
    assert store.remove_orphans()["orphanFiles"] == 1 and not orphan.exists()


def test_save_remains_usable_from_inside_retention_cleanup(tmp_path) -> None:
    """save_bytes runs cleanup_expired while holding the lock; the lock must be reentrant."""
    store = _store(tmp_path, Collection())
    assert store._mutation_lock.acquire(timeout=1)
    try:
        assert store.save_bytes("u", "user", "a.pcap", b"abc")["sizeBytes"] == 3
    finally:
        store._mutation_lock.release()
