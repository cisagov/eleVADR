"""Remove captured credentials from reports saved before central redaction existed.

Reports are stored as JSON under ``<storage>/users/<owner>/reports/``. Findings in
older reports may contain raw log rows with cleartext passwords (``flows``) or FTP
``PASS`` arguments (provenance). This tool redacts them in place.

    python -m backend.auth.scrub_saved_reports            # dry run: report only
    python -m backend.auth.scrub_saved_reports --apply    # rewrite files atomically

Backups taken before the fix still contain the original values; delete or
re-create them after scrubbing.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from backend.integration.finding_redaction import redact_tree

DEFAULT_STORAGE_ROOT = Path(__file__).resolve().parents[2] / "storage"


def scrub_report(report: dict[str, Any]) -> int:
    """Redact credential material in a saved report in place; return fields changed."""
    insights = report.get("arch_insights")
    findings = insights.get("detector_findings") if isinstance(insights, dict) else None
    if not isinstance(findings, list):
        return 0
    total = 0
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        flows = finding.get("flows")
        if isinstance(flows, list):
            finding["flows"], count = redact_tree(flows)
            total += count
        metadata = finding.get("metadata")
        if isinstance(metadata, dict) and "zeek_provenance" in metadata:
            metadata["zeek_provenance"], count = redact_tree(metadata["zeek_provenance"])
            total += count
    return total


def _write_atomic(path: Path, payload: str) -> None:
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.stem}-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def scrub_storage(root: Path, *, apply: bool) -> dict[str, Any]:
    """Scan every saved report under ``root``; rewrite changed ones when ``apply``."""
    summary: dict[str, Any] = {"scanned": 0, "withCredentials": 0, "fieldsRedacted": 0, "rewritten": 0, "errors": []}
    for path in sorted((root / "users").glob("*/reports/*.json")):
        summary["scanned"] += 1
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            summary["errors"].append(f"{path.name}: {type(exc).__name__}")
            continue
        if not isinstance(report, dict):
            continue
        count = scrub_report(report)
        if count == 0:
            continue
        summary["withCredentials"] += 1
        summary["fieldsRedacted"] += count
        if apply:
            _write_atomic(path, json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
            summary["rewritten"] += 1
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="rewrite reports (default is a dry run)")
    parser.add_argument("--root", type=Path, default=Path(os.environ.get("ELEVADR_STORAGE_ROOT", str(DEFAULT_STORAGE_ROOT))))
    args = parser.parse_args()
    summary = scrub_storage(args.root.resolve(), apply=args.apply)
    mode = "APPLIED" if args.apply else "DRY RUN (no files changed; pass --apply)"
    print(f"{mode}: scanned={summary['scanned']} reportsWithCredentials={summary['withCredentials']} "
          f"fieldsRedacted={summary['fieldsRedacted']} rewritten={summary['rewritten']}")
    for error in summary["errors"]:
        print(f"WARNING: could not read {error}")
    return 1 if summary["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
