from __future__ import annotations

from backend.integration.coverage import attach_coverage, build_coverage_summary
from backend.integration.detector_runtime import ensure_detector_package


def _ctx(**logs):
    ensure_detector_package()
    from elevadr_modules.models import AnalysisContext

    return AnalysisContext(**logs)


def _registry():
    ensure_detector_package()
    from elevadr_modules.registry import MODULES

    return MODULES


def test_status_distinguishes_findings_no_findings_and_missing_inputs() -> None:
    modules = _registry()
    dns_row = {"timestamp": 1.0, "source_ip": "10.0.0.5", "destination_ip": "10.0.0.53", "query": "a.example"}
    ctx = _ctx(dns=[dns_row])

    present = {"module_id": "ot_external_dns_resolver", "findings": []}       # requires dns, which exists
    attach_coverage(modules["ot_external_dns_resolver"], ctx, present)
    assert present["coverage"]["status"] == "no_findings"
    assert present["coverage"]["input_rows"] == {"dns": 1}

    absent = {"module_id": "ot_management_certificate_risk", "findings": []}   # requires ssl + x509, absent
    attach_coverage(modules["ot_management_certificate_risk"], ctx, absent)
    assert absent["coverage"]["status"] == "insufficient_inputs"
    assert absent["coverage"]["inputs_missing"] == ["ssl", "x509"]

    fired = {"module_id": "ot_external_dns_resolver", "findings": [{"title": "x"}]}
    attach_coverage(modules["ot_external_dns_resolver"], ctx, fired)
    assert fired["coverage"]["status"] == "findings"


def test_one_of_requirement_needs_only_one_log() -> None:
    modules = _registry()
    result = {"module_id": "engineering_workstation_control_burst", "findings": []}   # any of modbus/dnp3/s7comm/enip/cip
    attach_coverage(modules["engineering_workstation_control_burst"], _ctx(modbus=[{"timestamp": 1.0}]), result)
    assert result["coverage"]["status"] == "no_findings" and not result["coverage"]["required_any_of_missing"]
    empty = {"module_id": "engineering_workstation_control_burst", "findings": []}
    attach_coverage(modules["engineering_workstation_control_burst"], _ctx(), empty)
    assert empty["coverage"]["status"] == "insufficient_inputs" and empty["coverage"]["required_any_of_missing"]


def test_modules_with_no_declared_inputs_are_flagged_and_stub_modules_do_not_crash() -> None:
    class Stub:           # no .metadata at all (dataset 11 uses such stubs)
        pass

    out = {"findings": []}
    attach_coverage(Stub(), _ctx(), out)
    assert "coverage" not in out

    modules = _registry()
    undeclared = [m for m, mod in modules.items() if not (mod.metadata.required_logs or mod.metadata.required_any_logs)]
    assert undeclared, "expected at least one module without declared inputs"
    row = {"module_id": undeclared[0], "findings": []}
    attach_coverage(modules[undeclared[0]], _ctx(), row)
    assert row["coverage"]["inputs_declared"] is False and row["coverage"]["status"] == "no_findings"


def test_summary_counts_sufficient_inputs_separately_from_findings() -> None:
    modules = _registry()
    ctx = _ctx(dns=[{"timestamp": 1.0, "source_ip": "10.0.0.5", "destination_ip": "10.0.0.53", "query": "a"}])
    ids = ["ot_external_dns_resolver", "ot_management_certificate_risk", "dns_source_drift"]
    results = []
    for module_id, findings in zip(ids, ([], [], [{"title": "f"}])):
        r = {"module_id": module_id, "findings": findings}
        attach_coverage(modules[module_id], ctx, r)
        results.append(r)
    summary = build_coverage_summary(registry=modules, requested_ids=ids, module_results=results, module_errors=[], context=ctx)
    assert summary["with_findings"] == ["dns_source_drift"]
    assert summary["evaluated_without_findings"] == ["ot_external_dns_resolver"]
    assert summary["insufficient_inputs"] == ["ot_management_certificate_risk"]
    assert summary["sufficient_inputs_over_completed"] == "2/3" and summary["fired_over_completed"] == "1/3"
    assert summary["modules_not_selected"] == len(modules) - 3
    assert set(summary["modules_disabled_by_default_and_not_selected"]) == {
        "kerberos_asrep_roastable_accounts", "smb_signing_disabled_ntlmv1"}
    assert summary["zeek_log_rows"] == {"dns": 1}
