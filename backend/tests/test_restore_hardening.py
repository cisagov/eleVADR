from __future__ import annotations

import hashlib
import json
import stat
import types
import zipfile
from pathlib import Path

import pytest

from backend.auth import backup_restore as br

EMPTY_DOC = b"\x05\x00\x00\x00\x00"  # the smallest valid BSON document


def _manifest(collections: dict, storage: dict) -> dict:
    return {
        "format": br.FORMAT, "createdAt": "2026-01-01T00:00:00+00:00", "database": "elevadr",
        "collections": collections, "storageFiles": storage, "settings": {}, "secretMaterialIncluded": False,
    }


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _archive(tmp_path: Path, *, docs: int = 2, files: dict[str, bytes] | None = None, manifest_edit=None,
             extra: dict[str, bytes] | None = None, name: str = "b.zip") -> Path:
    """A well-formed backup, optionally altered to model a hostile one."""
    files = {"users/u1/reports/r1.json": b'{"a":1}'} if files is None else files
    bson = EMPTY_DOC * docs
    manifest = _manifest(
        {"reports": {"file": "mongo/reports.bsonseq", "count": docs, "sha256": _sha(bson)}},
        {rel: {"size": len(data), "sha256": _sha(data)} for rel, data in files.items()},
    )
    if manifest_edit:
        manifest_edit(manifest)
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        zf.writestr("mongo/reports.bsonseq", bson)
        for rel, data in files.items():
            zf.writestr(f"storage/{rel}", data)
        for rel, data in (extra or {}).items():
            zf.writestr(rel, data)
    return path


# ---- the happy path still works ------------------------------------------------------------------------

def test_a_genuine_backup_validates(tmp_path) -> None:
    manifest = br.validate_backup(_archive(tmp_path))
    assert manifest["collections"]["reports"]["count"] == 2


def test_nested_directories_and_directory_entries_extract_correctly(tmp_path) -> None:
    path = tmp_path / "d.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("a/", b"")
        zf.writestr("a/b/c.txt", b"hello")
    out = tmp_path / "out"
    out.mkdir()
    br._safe_extract(path, out)
    assert (out / "a" / "b" / "c.txt").read_bytes() == b"hello"


# ---- manifest paths and names (F-10) -----------------------------------------------------------------------

@pytest.mark.parametrize("bad_file", [
    "../../outside.bsonseq", "/etc/passwd", "mongo/other.bsonseq", "mongo/../reports.bsonseq", "C:/x.bsonseq", "",
])
def test_a_manifest_cannot_point_a_collection_at_another_file(tmp_path, bad_file) -> None:
    path = _archive(tmp_path, manifest_edit=lambda m: m["collections"]["reports"].update(file=bad_file))
    with pytest.raises(ValueError, match="Unexpected data file"):
        br.validate_backup(path)


@pytest.mark.parametrize("name", ["system.users", "system.profile", "a/b", "a$b", "..", "x" * 200, ""])
def test_unsafe_collection_names_are_rejected(tmp_path, name) -> None:
    def edit(manifest):
        manifest["collections"] = {name: manifest["collections"].pop("reports")}
    with pytest.raises(ValueError, match="Unsafe collection name"):
        br.validate_backup(_archive(tmp_path, manifest_edit=edit))


@pytest.mark.parametrize("rel", [
    "users/../../evil.txt", "../evil.txt", "/etc/passwd", "C:/Windows/x", "other/u1/r.json", "users",
    "users\\..\\..\\evil.txt", "users//u1/r.json", "users/./u1/r.json",
])
def test_storage_paths_in_the_manifest_must_stay_under_users(tmp_path, rel) -> None:
    def edit(manifest):
        manifest["storageFiles"] = {rel: {"size": 1, "sha256": "0" * 64}}
    with pytest.raises(ValueError, match="Unsafe storage path"):
        br.validate_backup(_archive(tmp_path, files={}, manifest_edit=edit))


def test_the_safe_storage_path_helper_accepts_what_backups_actually_contain() -> None:
    for rel in ("users/u1/reports/r1.json", "users/u1/pcaps/abc123.pcap", "users/u-1/pcaps/.abc-xyz.tmp"):
        assert br._safe_storage_path(rel) == rel


# ---- files the manifest does not list (F-10) ------------------------------------------------------------------

@pytest.mark.parametrize("extra", [
    {"storage/users/u1/reports/planted.json": b"{}"},
    {"mongo/users.bsonseq": EMPTY_DOC},
    {"notes.txt": b"hello"},
    {"storage/users/u2/pcaps/x.pcap": b"\x00"},
])
def test_unlisted_files_make_the_backup_invalid(tmp_path, extra) -> None:
    with pytest.raises(ValueError, match="does not list"):
        br.validate_backup(_archive(tmp_path, extra=extra))


def test_tampered_content_is_still_reported_as_a_mismatch(tmp_path) -> None:
    path = _archive(tmp_path, manifest_edit=lambda m: m["storageFiles"]["users/u1/reports/r1.json"].update(sha256="0" * 64))
    with pytest.raises(ValueError, match="Storage backup mismatch"):
        br.validate_backup(path)


# ---- unpacking safety -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("member", ["/abs.txt", "../up.txt", "a/../../up.txt", "C:/drive.txt", "a\\..\\..\\up.txt"])
def test_unsafe_member_names_are_rejected(tmp_path, member) -> None:
    path = tmp_path / "bad.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(member, b"x")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ValueError, match="Unsafe archive member"):
        br._safe_extract(path, out)
    assert not list(out.rglob("*")) and not (tmp_path / "up.txt").exists()


def test_symbolic_links_are_rejected(tmp_path) -> None:
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("storage/users/u1/link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ValueError, match="link"):
        br._safe_extract(path, out)


def test_an_archive_that_would_unpack_beyond_the_limit_is_refused_before_writing(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_BACKUP_MAX_UNPACKED_GB", "0.000001")  # about 1 KiB
    path = tmp_path / "bomb.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.bin", b"\x00" * 50_000)  # compresses to almost nothing
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ValueError, match="would unpack to"):
        br._safe_extract(path, out)
    assert not list(out.iterdir())


def test_many_small_files_are_counted_together(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_BACKUP_MAX_UNPACKED_GB", "0.000003")  # about 3 KiB
    path = tmp_path / "many.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for index in range(10):
            zf.writestr(f"f{index}.bin", b"x" * 1000)  # each under the limit, together over it
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ValueError, match="would unpack to"):
        br._safe_extract(path, out)


def test_the_limit_never_exceeds_free_disk_space(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_BACKUP_MAX_UNPACKED_GB", "1000")
    monkeypatch.setattr(br.shutil, "disk_usage", lambda _p: types.SimpleNamespace(free=1000))
    assert br._unpack_limit(tmp_path) == 900


def test_an_unparseable_limit_falls_back_to_the_default(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ELEVADR_BACKUP_MAX_UNPACKED_GB", "lots")
    monkeypatch.setattr(br.shutil, "disk_usage", lambda _p: types.SimpleNamespace(free=10**15))
    assert br._unpack_limit(tmp_path) == 64 * 1024**3


def test_too_many_entries_are_refused(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(br, "MAX_ARCHIVE_ENTRIES", 3)
    path = tmp_path / "entries.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for index in range(5):
            zf.writestr(f"f{index}", b"x")
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ValueError, match="too many entries"):
        br._safe_extract(path, out)


# ---- BSON sequence handling ------------------------------------------------------------------------------------------

def test_scan_counts_documents_without_decoding_them(tmp_path) -> None:
    path = tmp_path / "c.bsonseq"
    path.write_bytes(EMPTY_DOC * 7)
    assert br._scan_bsonseq(path) == 7
    path.write_bytes(b"")
    assert br._scan_bsonseq(path) == 0


@pytest.mark.parametrize("content", [
    EMPTY_DOC + b"\x05\x00",                       # truncated header
    EMPTY_DOC + b"\x10\x00\x00\x00\x00",           # declares 16 bytes, holds 5
    b"\x04\x00\x00\x00\x00",                       # impossible size
    (br.MAX_BSON_DOCUMENT_BYTES + 1).to_bytes(4, "little") + b"\x00" * 8,  # beyond MongoDB's own limit
    b"\xff\xff\xff\xff\x00",                       # negative size
])
def test_scan_rejects_malformed_sequences(tmp_path, content) -> None:
    path = tmp_path / "c.bsonseq"
    path.write_bytes(content)
    with pytest.raises(ValueError):
        br._scan_bsonseq(path)


def test_restore_inserts_documents_in_bounded_batches(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(br, "RESTORE_BATCH", 3)
    monkeypatch.setattr(br, "_iter_bsonseq", lambda _path: iter([{"n": n} for n in range(8)]))
    inserted: list[list[dict]] = []
    dropped: list[str] = []

    class Collection:
        def __init__(self, name):
            self.name = name

        def insert_many(self, batch, ordered=True):
            assert ordered is True and len(batch) <= 3
            inserted.append(list(batch))

        def drop(self):
            dropped.append(self.name)

    class Database:
        def list_collection_names(self):
            return ["old", "system.views"]

        def __getitem__(self, name):
            return Collection(name)

    manifest = {"collections": {"reports": {"file": "mongo/reports.bsonseq"}}}
    br._restore_database(Database(), tmp_path, manifest)
    assert dropped == ["old"], "system collections are left alone"
    assert [len(batch) for batch in inserted] == [3, 3, 2]
    assert [doc["n"] for batch in inserted for doc in batch] == list(range(8))


def test_bson_round_trip_when_the_driver_is_installed(tmp_path) -> None:
    bson = pytest.importorskip("bson")
    path = tmp_path / "c.bsonseq"
    docs = [{"_id": index, "name": f"n{index}"} for index in range(5)]
    path.write_bytes(b"".join(bson.BSON.encode(doc) for doc in docs))
    assert br._scan_bsonseq(path) == 5
    assert list(br._iter_bsonseq(path)) == docs


# ---- end to end through restore_backup (database stubbed) ---------------------------------------------------------------

class _FakeClient:
    def __getitem__(self, _name):
        return object()

    def close(self):
        pass


def _stub_database(monkeypatch, *, fail_first_restore: bool = False):
    monkeypatch.setattr(br, "_connect", lambda: (_FakeClient(), types.SimpleNamespace(mongodb_database="elevadr")))
    monkeypatch.setattr(br, "_dump_database", lambda _db, out: out.mkdir(parents=True, exist_ok=True) or {})
    calls = {"n": 0}

    def restore(_db, _stage, _manifest):
        calls["n"] += 1
        if fail_first_restore and calls["n"] == 1:
            raise RuntimeError("database refused the restore")

    monkeypatch.setattr(br, "_restore_database", restore)
    return calls


def test_restore_copies_exactly_the_listed_files_and_replaces_old_storage(tmp_path, monkeypatch) -> None:
    storage = tmp_path / "live"
    (storage / "users/u1/reports").mkdir(parents=True)
    (storage / "users/u1/reports/old.json").write_text("old")
    monkeypatch.setattr(br, "STORAGE_ROOT", storage)
    _stub_database(monkeypatch)
    archive = _archive(tmp_path, files={"users/u1/reports/r1.json": b'{"a":1}', "users/u2/pcaps/c.pcap": b"PCAP"})

    br.restore_backup(archive, yes=True, allow_unencrypted=True)

    assert sorted(p.relative_to(storage).as_posix() for p in storage.rglob("*") if p.is_file()) == [
        "users/u1/reports/r1.json", "users/u2/pcaps/c.pcap",
    ]
    assert (storage / "users/u2/pcaps/c.pcap").read_bytes() == b"PCAP"


def test_a_hostile_archive_is_refused_before_live_storage_is_touched(tmp_path, monkeypatch) -> None:
    storage = tmp_path / "live"
    (storage / "users/u1/reports").mkdir(parents=True)
    keep = storage / "users/u1/reports/keep.json"
    keep.write_text("precious")
    monkeypatch.setattr(br, "STORAGE_ROOT", storage)
    _stub_database(monkeypatch)
    archive = _archive(tmp_path, extra={"storage/users/u1/reports/planted.json": b"{}"})

    with pytest.raises(ValueError, match="does not list"):
        br.restore_backup(archive, yes=True, allow_unencrypted=True)

    assert keep.read_text() == "precious" and not (storage / "users/u1/reports/planted.json").exists()


def test_a_failed_restore_puts_the_previous_storage_back(tmp_path, monkeypatch) -> None:
    storage = tmp_path / "live"
    (storage / "users/u1/reports").mkdir(parents=True)
    (storage / "users/u1/reports/keep.json").write_text("precious")
    monkeypatch.setattr(br, "STORAGE_ROOT", storage)
    _stub_database(monkeypatch, fail_first_restore=True)

    with pytest.raises(RuntimeError, match="refused"):
        br.restore_backup(_archive(tmp_path), yes=True, allow_unencrypted=True)

    assert (storage / "users/u1/reports/keep.json").read_text() == "precious"
    assert not (storage / "users/u1/reports/r1.json").exists()
