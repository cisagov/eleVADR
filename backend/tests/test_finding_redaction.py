from __future__ import annotations

import json
from pathlib import Path

from backend.integration.analysis_service import analyze_detection_request
from backend.integration.detector_runtime import ensure_detector_package
from backend.integration.finding_calibration import calibrate_module_result
from backend.integration.finding_provenance import attach_finding_provenance
from backend.integration.finding_redaction import (
    REDACTED,
    is_sensitive_field,
    redact_finding_flows,
    redact_flow,
    scrub_text,
)
from backend.integration.pcap_analysis import analyze_zeek_evidence_to_report

ROOT = Path(__file__).resolve().parents[1]
SECRET = "Sup3rSecret!"


def _http_rows(count: int = 12) -> list[dict]:
    return [
        {
            "ts": 1760100000.0 + index,
            "uid": f"C{index}",
            "id.orig_h": "10.1.1.5",
            "id.orig_p": 40000 + index,
            "id.resp_h": "10.2.2.9",
            "id.resp_p": 80,
            "method": "POST",
            "host": "plc.local",
            "uri": "/login",
            "status_code": 401,
            "username": "admin",
            "password": SECRET,
            "user_agent": "test",
        }
        for index in range(count)
    ]


def _request(selected: list[str]) -> dict:
    request = json.loads((ROOT / "examples" / "analysis_request.json").read_text(encoding="utf-8"))
    request["profile"]["selectedModules"] = selected
    return request


# ---- unit behavior ---------------------------------------------------------

def test_sensitive_field_rules() -> None:
    for key in ("password", "auth_password", "community", "Authorization", "client_secret", "cookie_vars", "pass", "psk"):
        assert is_sensitive_field(key), key
    for key in ("username", "uri", "host", "status_code", "orig_bytes", "command"):
        assert not is_sensitive_field(key), key
    assert is_sensitive_field("arg", {"command": "PASS"})
    assert is_sensitive_field("arg", {"command": "pass"})
    assert not is_sensitive_field("arg", {"command": "RETR"})
    assert not is_sensitive_field("arg")


def test_redact_flow_masks_values_but_keeps_shape_and_flags() -> None:
    row = {
        "username": "admin",
        "password": SECRET,
        "community": "public",
        "empty_password": "",
        "unset_password": "-",
        "password_redacted": True,
        "authorization": None,
        "status_code": 401,
    }
    out = redact_flow(row)
    assert out["username"] == "admin" and out["status_code"] == 401
    assert out["password"] == REDACTED and out["community"] == REDACTED
    assert out["empty_password"] == "" and out["unset_password"] == "-"
    assert out["password_redacted"] is True and out["authorization"] is None
    assert list(out) == list(row)


def test_redact_flow_never_mutates_the_original_row() -> None:
    row = {"password": SECRET, "nested": {"token": SECRET}, "items": [{"secret": SECRET}]}
    snapshot = json.dumps(row, sort_keys=True)
    out = redact_flow(row)
    assert json.dumps(row, sort_keys=True) == snapshot
    assert out["nested"]["token"] == REDACTED and out["items"][0]["secret"] == REDACTED


def test_ftp_pass_argument_and_url_secrets_are_masked() -> None:
    out = redact_flow({"command": "PASS", "arg": SECRET, "uri": f"/login?user=a&password={SECRET}&x=1"})
    assert out["arg"] == REDACTED
    assert SECRET not in out["uri"] and "user=a" in out["uri"] and "x=1" in out["uri"]
    assert scrub_text("/a?api_key=abc&b=2") == f"/a?api_key={REDACTED}&b=2"
    assert scrub_text("no equals sign") == "no equals sign"


# ---- full pipelines --------------------------------------------------------

def test_analysis_service_response_contains_no_captured_password() -> None:
    request = _request(["brute_force_authentication"])
    request["logs"] = {"http": _http_rows()}
    response = analyze_detection_request(request)
    assert response["status"] == "completed"
    findings = [f for result in response["moduleResults"] for f in result.get("findings", [])]
    assert findings, "the scenario must actually produce a finding or this test proves nothing"
    assert SECRET not in json.dumps(response)
    assert findings[0]["flows"][0]["password"] == REDACTED
    assert findings[0]["flows"][0]["username"] == "admin"


def test_saved_report_pipeline_contains_no_captured_password(tmp_path) -> None:
    (tmp_path / "http.json").write_text("\n".join(json.dumps(row) for row in _http_rows()), encoding="utf-8")
    request = _request(["brute_force_authentication"])
    report = analyze_zeek_evidence_to_report(tmp_path, request["profile"], source_filename="site.pcap")
    findings = report["arch_insights"]["detector_findings"]
    assert findings, "the scenario must actually produce a finding or this test proves nothing"
    assert SECRET not in json.dumps(report)


def test_no_detector_module_leaks_credentials_from_any_credential_bearing_log() -> None:
    """Regression guard: run all 75 modules over credential-bearing rows."""
    context_type, modules, _ = ensure_detector_package()
    secret_fields = {
        "password": SECRET, "passwd": SECRET, "auth_password": SECRET, "community": SECRET,
        "secret": SECRET, "token": SECRET, "authorization": SECRET, "cookie": SECRET, "pass": SECRET,
    }

    def rows(credentials: bool) -> list[dict]:
        out = []
        for index in range(14):
            row = {
                "ts": 1760100000.0 + index * 3, "uid": f"C{index}", "id.orig_h": f"10.1.1.{5 + index % 3}",
                "id.orig_p": 40000 + index, "id.resp_h": "10.2.2.9", "id.resp_p": 80, "proto": "tcp",
                "service": "http", "method": "POST", "host": "plc.local", "status_code": 401, "username": f"user{index % 2}", "orig_bytes": 500 + index, "resp_bytes": 900,
                "conn_state": "SF", "success": False, "function_code": 6, "function_name": "write_single_register",
            }
            if credentials:
                row.update(secret_fields)
                row.update({"command": "PASS", "arg": SECRET, "uri": "/login?password=" + SECRET})
            out.append(row)
        return out

    credential_logs = {"http", "ftp", "telnet", "login", "snmp", "ldap_bind", "smtp"}
    all_logs = [
        name for name in context_type.__dataclass_fields__ if name != "metadata"
    ]
    context = context_type(**{name: rows(name in credential_logs) for name in all_logs}, metadata={})

    findings_seen = 0
    for module_id, module in modules.items():
        result = module.analyze(context)
        calibrate_module_result(module, result)
        attach_finding_provenance(module, result, context)
        redact_finding_flows(result)
        serialized = json.dumps(result.to_dict() if hasattr(result, "to_dict") else dict(result), default=str)
        findings_seen += len(getattr(result, "findings", []) or [])
        assert SECRET not in serialized, f"{module_id} leaked a credential"
    assert findings_seen >= 2, "the probe must exercise real findings"
