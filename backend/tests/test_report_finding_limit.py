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
