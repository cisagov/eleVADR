"""Dataset 21 runner.

``--record``  run the live Zeek pipeline and write what it observed to
              fixtures/21_legacy_services_observed.json for human review.
(default)     compare a live run against the reviewed manifest.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from backend.integration.pcap_analysis import analyze_pcap_to_report
from backend.regression.dataset21_fixture_builder import (
    CONTEXT, FIXTURE, FTP_PASSWORD, HTTP_PASSWORD, MANIFEST, OBSERVED, build_fixture,
)


def _observe() -> dict[str, Any]:
    build_fixture()
    profile = json.loads(CONTEXT.read_text(encoding="utf-8"))
    report = analyze_pcap_to_report(FIXTURE, profile, source_filename=FIXTURE.name)
    arch = report.get("arch_insights") or {}
    prov = arch.get("analysis_provenance") or {}
    rows = [r for r in (arch.get("detector_results") or []) if isinstance(r, dict)]
    findings = {str(r["module_id"]): len(r.get("findings") or []) for r in rows if r.get("findings")}
    blob = json.dumps(report, default=str)
    return {
        "detectorModulesCompleted": prov.get("detector_modules_completed"),
        "detectorModulesFailed": prov.get("detector_modules_failed"),
        "zeekLogTypes": sorted((prov.get("zeek_log_types") or {}).keys()),
        "modulesWithFindings": dict(sorted(findings.items())),
        "findingCount": sum(findings.values()),
        "plaintextFtpPasswordInReport": FTP_PASSWORD in blob,
        "plaintextHttpPasswordInReport": HTTP_PASSWORD in blob,
    }


def run(verbose: bool = True) -> list[str]:
    try:
        observed = _observe()
    except Exception as exc:
        return [f"PCAP pipeline failed: {type(exc).__name__}: {exc}"]
    if not MANIFEST.exists():
        return ["No reviewed manifest yet; run with --record and review the output first."]
    expected = json.loads(MANIFEST.read_text(encoding="utf-8"))["expected"]
    failures = [f"{k}: expected {v!r}, got {observed.get(k)!r}" for k, v in expected.items() if observed.get(k) != v]
    if observed["plaintextFtpPasswordInReport"] or observed["plaintextHttpPasswordInReport"]:
        failures.append("a captured password appears in cleartext in the report")
    if verbose:
        print("FAIL" if failures else "PASS", "21_legacy_services")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    if args.record:
        try:
            observed = _observe()
        except Exception as exc:
            print(f"PCAP pipeline failed: {type(exc).__name__}: {exc}")
            return 1
        OBSERVED.write_text(json.dumps(observed, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(observed, indent=2, sort_keys=True))
        print(f"\nWrote {OBSERVED}. Review it, then send me this output.")
        return 0
    failures = run()
    for item in failures:
        print("  -", item)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
