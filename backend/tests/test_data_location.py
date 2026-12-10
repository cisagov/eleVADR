from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from backend.auth import local_runtime as lr
from backend.integration import deployment_preflight

ONEDRIVE = r"C:\Users\BECKBR\OneDrive - Idaho National Laboratory\Desktop\eleVADR"


@pytest.mark.parametrize("path,expected", [
    (ONEDRIVE, "OneDrive - Idaho National Laboratory"),
    (r"C:\Users\a\OneDrive\Desktop\x", "OneDrive"),
    ("/home/u/Dropbox/project", "Dropbox"),
    (r"D:\Google Drive\work\x", "Google Drive"),
    ("/Users/u/Library/Mobile Documents/com~apple~CloudDocs/proj", "com~apple~CloudDocs"),
    ("/Users/u/Library/Mobile Documents/iCloud~x/y", "iCloud~x"),
    ("/srv/Box/x", "Box"),
    (r"C:\dev\eleVADR", None),
    (r"C:\Users\x\Documents\boxing", None),
    ("/data/mybox/x", None),
    ("/opt/eleVADR", None),
])
def test_cloud_sync_folders_are_recognized_without_false_positives(path, expected) -> None:
    assert lr.detect_cloud_sync(path) == expected


def test_each_synced_location_is_reported_separately() -> None:
    lines = lr.sync_warnings(Path(ONEDRIVE), Path(r"C:\dev\data"), Path(ONEDRIVE) / "backups")
    text = "\n".join(lines)
    assert ".elevadr-platform.env" in text and "backups" in text and "retained PCAPs" not in text
    assert "ELEVADR_STORAGE_ROOT" in text and "OneDrive - Idaho National Laboratory" in text


def test_relocating_storage_and_backups_clears_those_warnings_but_not_the_secrets_file() -> None:
    lines = lr.sync_warnings(Path(ONEDRIVE), Path(r"C:\dev\data"), Path(r"C:\dev\backups"))
    assert any(".elevadr-platform.env" in line for line in lines)
    assert not any("retained PCAPs" in line or "backup archives" in line for line in lines)


def test_nothing_is_reported_for_an_unsynced_installation() -> None:
    assert lr.sync_warnings(Path(r"C:\dev\eleVADR"), Path(r"C:\dev\data"), Path(r"C:\dev\backups")) == []


def test_preflight_reports_the_data_location_as_a_warning_never_a_failure(monkeypatch) -> None:
    monkeypatch.setattr(lr, "sync_warnings", lambda *a, **k: ["secrets live in OneDrive"])
    checks = {check.name: check for check in deployment_preflight.collect()}
    assert checks["data location"].status == "WARN" and not checks["data location"].failed
    monkeypatch.setattr(lr, "sync_warnings", lambda *a, **k: [])
    assert {c.name: c for c in deployment_preflight.collect()}["data location"].status == "PASS"


def test_backups_follow_a_relocated_storage_root(tmp_path, monkeypatch) -> None:
    from backend.auth import backup_restore

    monkeypatch.setenv("ELEVADR_STORAGE_ROOT", str(tmp_path / "elsewhere"))
    try:
        importlib.reload(backup_restore)
        assert backup_restore.STORAGE_ROOT == (tmp_path / "elsewhere").resolve()
    finally:
        monkeypatch.delenv("ELEVADR_STORAGE_ROOT", raising=False)
        importlib.reload(backup_restore)
    assert backup_restore.STORAGE_ROOT.name == "storage"
