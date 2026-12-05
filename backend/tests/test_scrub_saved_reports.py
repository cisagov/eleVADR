from __future__ import annotations

import json
from pathlib import Path

from backend.auth import scrub_saved_reports as tool

SECRET = "Sup3rSecret!"


def _report() -> dict:
    return {
        "report_id": "r1",
        "arch_insights": {
            "detector_findings": [
                {
                    "title": "Brute force",
                    "flows": [{"username": "admin", "password": SECRET}, {"command": "PASS", "arg": SECRET}],
                    "metadata": {"zeek_provenance": {"sources": [{"fields": {"command": "PASS", "arg": SECRET}}]}, "keep": 1},
                },
                {"title": "Clean", "flows": [{"host": "plc", "status_code": 200}], "metadata": {}},
            ]
        },
    }


def _store(tmp_path: Path, reports: dict[str, object]) -> Path:
    directory = tmp_path / "users" / "owner1" / "reports"
    directory.mkdir(parents=True)
    for name, body in reports.items():
        (directory / name).write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")
    return tmp_path


def test_scrub_report_redacts_flows_and_provenance_in_place() -> None:
    report = _report()
    changed = tool.scrub_report(report)
    assert changed == 3  # flow password, flow PASS arg, provenance PASS arg
    assert SECRET not in json.dumps(report)
    finding = report["arch_insights"]["detector_findings"][0]
    assert finding["flows"][0]["username"] == "admin"
    assert finding["metadata"]["keep"] == 1
    assert tool.scrub_report(report) == 0, "second pass must be a no-op"


def test_dry_run_changes_nothing_and_apply_rewrites(tmp_path) -> None:
    root = _store(tmp_path, {"r1.json": _report(), "other.json": {"not": "a report"}, "broken.json": "{not json"})
    path = root / "users" / "owner1" / "reports" / "r1.json"
    before = path.read_text(encoding="utf-8")

    dry = tool.scrub_storage(root, apply=False)
    assert dry["scanned"] == 3 and dry["withCredentials"] == 1 and dry["rewritten"] == 0
    assert dry["errors"] and path.read_text(encoding="utf-8") == before

    applied = tool.scrub_storage(root, apply=True)
    assert applied["rewritten"] == 1 and SECRET not in path.read_text(encoding="utf-8")
    again = tool.scrub_storage(root, apply=True)
    assert again["withCredentials"] == 0 and again["rewritten"] == 0
    assert not list(path.parent.glob(".*.tmp")), "no temp files may be left behind"


def test_empty_storage_is_fine(tmp_path) -> None:
    assert tool.scrub_storage(tmp_path, apply=True)["scanned"] == 0
