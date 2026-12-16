from backend.integration.report_builder import _limit_findings


def _rows(pad):
    return [
        {"module_id": "a", "findings": [{"severity": "low", "n": i, "pad": "x" * pad} for i in range(400)]},
        {"module_id": "b", "findings": [{"severity": "high", "n": i, "pad": "x" * pad} for i in range(150)] + [{"severity": "low", "n": 9, "pad": ""}]},
    ]


def test_under_the_budget_nothing_changes():
    rows = _rows(10)
    out, limit = _limit_findings(rows, 8)
    assert out is rows and limit is None


def test_over_the_budget_keeps_most_severe_first_and_reports_totals():
    out, limit = _limit_findings(_rows(5000), 1)  # ~550 findings of ~5 KB against a 1 MB budget
    assert limit and limit["total"] == 551 and limit["listed"] < 551
    b = next(r for r in out if r["module_id"] == "b")
    assert len(b["findings"]) == 150 and all(f["severity"] == "high" for f in b["findings"])
    assert sum(len(r["findings"]) for r in out) == limit["listed"]
    assert next(r for r in out if r["module_id"] == "a")["findings_total"] == 400


def test_zero_means_unlimited():
    assert _limit_findings(_rows(5000), 0)[1] is None


def test_the_limit_says_what_was_left_out_by_severity_and_by_detector():
    out, limit = _limit_findings(_rows(5000), 1)
    omitted = limit["total"] - limit["listed"]
    assert omitted > 0
    assert sum(limit["omitted_by_severity"].values()) == omitted
    assert sum(entry["count"] for entry in limit["omitted_by_module"]) == omitted  # all of it, with so few detectors
    assert limit["omitted_module_count"] == len(limit["omitted_by_module"])
    # the most severe findings are kept first, so what is left out is the less severe end
    assert "high" not in limit["omitted_by_severity"] and limit["omitted_by_severity"]["low"] == omitted
    top = limit["omitted_by_module"][0]
    assert top["module_id"] == "a" and top["by_severity"] == {"low": top["count"]}
    kept_by_module = {r["module_id"]: len(r["findings"]) for r in out}
    assert top["count"] == 400 - kept_by_module["a"]


def _many(modules: int):
    rows = []
    for index in range(modules):
        rows.append({"module_id": f"m{index:02d}", "findings": [{"severity": "low", "pad": "x" * 3000} for _ in range(index + 40)]})
    rows.append({"module_id": "odd", "findings": [{"severity": "weird", "pad": "x" * 3000} for _ in range(40)] + [{"pad": "x" * 3000}]})
    return rows


def test_only_the_detectors_that_lost_the_most_are_named_and_unusual_severities_are_grouped():
    from backend.integration.report_builder import MAX_OMITTED_MODULES_LISTED

    _out, limit = _limit_findings(_many(20), 1)
    listed = limit["omitted_by_module"]
    assert len(listed) == MAX_OMITTED_MODULES_LISTED and limit["omitted_module_count"] > len(listed)
    counts = [entry["count"] for entry in listed]
    assert counts == sorted(counts, reverse=True), "biggest first"
    assert set(limit["omitted_by_severity"]) <= {"low", "unrated"}, "an unknown or missing severity is called unrated"


def test_the_breakdown_is_json_safe_and_reaches_the_report(monkeypatch):
    import json

    monkeypatch.setenv("ELEVADR_REPORT_MAX_FINDINGS_MB", "1")
    from types import SimpleNamespace

    from backend.integration.report_builder import build_elevadr_report

    profile = {"id": "p", "name": "x", "selectedModules": [], "schemaVersion": 3, "segments": [], "assets": []}
    report = build_elevadr_report(source_filename="x.pcap", profile=profile, context=SimpleNamespace(connections=[]), module_results=_rows(5000))
    limit = report["arch_insights"]["analysis_provenance"]["report_limits"]["findings"]
    assert limit["omitted_by_severity"]["low"] > 0 and json.loads(json.dumps(limit)) == limit
