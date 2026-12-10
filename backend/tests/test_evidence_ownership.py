from __future__ import annotations

import http.client
import threading
import time
import types
import uuid
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import pytest

from backend.auth.models import AuthPrincipal
from backend.integration import http_reference_server as server


@pytest.fixture(autouse=True)
def evidence_tokens(monkeypatch):
    from backend.runtime import zeek_runtime

    monkeypatch.setattr(zeek_runtime, "zeek_evidence_signature", lambda: {"zeek_policy_sha256": "p", "zeek_runtime": "r"})
    monkeypatch.setattr(server, "_AUTH_SERVICE", None)
    created: list[str] = []
    yield created
    for token in created:
        server._EVIDENCE_CACHE.pop(token, None)


def _register(tmp_path, created, owner):
    token, _record = server._register_evidence(tmp_path, "capture.pcap", "a" * 64, owner_id=owner)
    created.append(token)
    return token


def test_owner_can_see_and_lease_their_own_evidence(tmp_path, evidence_tokens) -> None:
    token = _register(tmp_path, evidence_tokens, "user-a")
    assert server._evidence_snapshot(token, owner_id="user-a")["filename"] == "capture.pcap"
    server._acquire_evidence(token, expected_filename="capture.pcap", owner_id="user-a")
    server._release_evidence(token)


def test_another_user_cannot_see_or_lease_it(tmp_path, evidence_tokens) -> None:
    token = _register(tmp_path, evidence_tokens, "user-a")
    assert server._evidence_snapshot(token, owner_id="user-b") is None
    assert server._evidence_snapshot(token) is None, "an anonymous caller is not the owner either"
    with pytest.raises(server.EvidenceExpired):
        server._acquire_evidence(token, owner_id="user-b")
    with pytest.raises(server.EvidenceExpired):
        server._acquire_evidence(token)
    assert server._EVIDENCE_CACHE[token]["leases"] == 0, "a refused caller must not take a lease"


def test_a_foreign_token_is_indistinguishable_from_an_expired_one(tmp_path, evidence_tokens) -> None:
    token = _register(tmp_path, evidence_tokens, "user-a")
    with pytest.raises(server.EvidenceExpired) as foreign:
        server._acquire_evidence(token, owner_id="user-b")
    with pytest.raises(server.EvidenceExpired) as missing:
        server._acquire_evidence(uuid.uuid4().hex, owner_id="user-b")
    assert str(foreign.value) == str(missing.value)


def test_anonymous_mode_still_works_without_owners(tmp_path, evidence_tokens) -> None:
    token = _register(tmp_path, evidence_tokens, None)
    assert server._evidence_snapshot(token) is not None
    server._acquire_evidence(token, expected_filename="capture.pcap")
    server._release_evidence(token)
    assert server._evidence_snapshot(token, owner_id="user-b") is None, "a signed-in user does not inherit anonymous evidence"


def test_the_owner_is_never_returned_to_clients(tmp_path, evidence_tokens) -> None:
    _token, record = server._register_evidence(tmp_path, "c.pcap", "b" * 64, owner_id="user-a")
    evidence_tokens.append(_token)
    exposed = {"pcapSha256": record.get("pcap_sha256"), "zeekPolicySha256": record.get("zeek_policy_sha256")}
    assert "user-a" not in str(exposed)


# ---- the background job -----------------------------------------------------------------------------------

def _job(job_id: str, owner: str | None) -> None:
    server._ANALYSIS_JOBS[job_id] = {"jobId": job_id, "ownerId": owner, "status": "queued", "stage": "queued"}


def test_analysis_job_runs_for_the_owner_and_fails_for_anyone_else(tmp_path, evidence_tokens) -> None:
    token = _register(tmp_path, evidence_tokens, "user-a")
    report = {"report_version": "2.0.0", "report_id": "r1", "executive_summary": {}, "modules": {}, "arch_insights": {}}
    try:
        with patch.object(server, "_runtime_signature_matches", return_value=True), patch.object(
            server, "analyze_zeek_evidence_to_report", return_value=report
        ) as analyze:
            _job("job-owner", "user-a")
            server._run_analysis_job("job-owner", None, "capture.pcap", {"schemaVersion": 3}, token, "a" * 64, "user-a", "alice")
            assert server._analysis_job_snapshot("job-owner")["status"] == "completed" and analyze.call_count == 1

            _job("job-other", "user-b")
            server._run_analysis_job("job-other", None, "capture.pcap", {"schemaVersion": 3}, token, "a" * 64, "user-b", "bob")
            assert server._analysis_job_snapshot("job-other")["status"] == "failed"
            assert analyze.call_count == 1, "another user's job must never read the evidence"
        assert server._EVIDENCE_CACHE[token]["leases"] == 0
    finally:
        server._ANALYSIS_JOBS.pop("job-owner", None)
        server._ANALYSIS_JOBS.pop("job-other", None)


# ---- through the real HTTP handler ---------------------------------------------------------------------

def _multipart(token: str) -> tuple[bytes, str]:
    boundary = "----elevadr-test"
    parts = [
        ("profile", '{"schemaVersion": 3}'),
        ("evidenceToken", token),
        ("sourceFilename", "capture.pcap"),
    ]
    body = "".join(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n' for name, value in parts
    ) + f"--{boundary}--\r\n"
    return body.encode(), f"multipart/form-data; boundary={boundary}"


def test_real_handler_refuses_another_users_evidence_token(tmp_path, monkeypatch, evidence_tokens) -> None:
    principals = {
        "Bearer token-a": AuthPrincipal("user-a", "alice", True, "analyst"),
        "Bearer token-b": AuthPrincipal("user-b", "bob", True, "analyst"),
    }

    def current_principal(authorization):
        if authorization not in principals:
            raise PermissionError("Authentication required")
        return principals[authorization]

    config = types.SimpleNamespace(enabled=True, cors_origins=("http://127.0.0.1:5173",))
    monkeypatch.setattr(server, "_AUTH_SERVICE", types.SimpleNamespace(config=config, current_principal=current_principal))
    token = _register(tmp_path, evidence_tokens, "user-a")
    body, content_type = _multipart(token)
    started: list[tuple] = []
    monkeypatch.setattr(server, "_run_analysis_job", lambda *args, **kwargs: started.append(args))

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request(
            "POST", server.PCAP_PATH, body=body,
            headers={"Authorization": "Bearer token-b", "Content-Type": content_type, "Content-Length": str(len(body))},
        )
        response = connection.getresponse()
        payload = response.read().decode()
        connection.close()
        assert response.status == 410 and "evidence_expired" in payload
        assert server._EVIDENCE_CACHE[token]["leases"] == 0 and started == []

        # the legitimate owner is not locked out: the job is queued for them with the same token
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request(
            "POST", server.PCAP_PATH, body=body,
            headers={"Authorization": "Bearer token-a", "Content-Type": content_type, "Content-Length": str(len(body))},
        )
        response = connection.getresponse()
        payload = response.read().decode()
        connection.close()
        assert response.status == 202 and "queued" in payload
        deadline = time.monotonic() + 5  # the job is handed to a worker thread, so give it a moment to start
        while not started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(started) == 1 and started[0][4] == token and started[0][6] == "user-a"
    finally:
        httpd.shutdown()
        httpd.server_close()
