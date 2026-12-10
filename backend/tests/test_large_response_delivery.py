from __future__ import annotations

import logging
import socket
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from backend.auth.config import AuthConfig
from backend.auth.models import ANONYMOUS_PRINCIPAL
from backend.integration import http_reference_server as server


class _OpenAuth:
    config = AuthConfig(enabled=False, jwt_secret="")

    def current_principal(self, authorization):
        return ANONYMOUS_PRINCIPAL


@pytest.fixture()
def big_job(monkeypatch):
    """A finished analysis whose result is large, served by the real handler with a short socket timeout."""
    monkeypatch.setattr(server, "_AUTH_SERVICE", _OpenAuth())
    monkeypatch.setattr(server.Handler, "timeout", 1)
    server._ANALYSIS_JOBS["big"] = {
        "ownerId": None, "jobId": "big", "status": "completed", "result": {"blob": "x" * 24_000_000}, "createdAt": 0, "updatedAt": 0,
    }
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        server._ANALYSIS_JOBS.pop("big", None)


def _request(port: int) -> socket.socket:
    client = socket.create_connection(("127.0.0.1", port), timeout=30)
    client.sendall(f"GET {server.PCAP_PATH}/big HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
    return client


def test_a_large_response_reaches_a_browser_that_reads_in_bursts(big_job) -> None:
    """The whole response used to share one 30-second timeout (1 s here), so a slow-reading client was cut off partway."""
    client = _request(big_job)
    received = 0
    started = time.monotonic()
    while True:
        chunk = client.recv(256 * 1024)
        if not chunk:
            break
        received += len(chunk)
        time.sleep(0.03)  # busy for a moment between reads
    client.close()
    assert time.monotonic() - started > 1.0, "the transfer must outlast the socket timeout for this test to mean anything"
    assert received > 24_000_000


def test_a_client_that_stops_reading_is_still_dropped_and_the_failure_is_logged(big_job, caplog) -> None:
    client = _request(big_job)
    with caplog.at_level(logging.WARNING, logger="elevadr.server"):
        client.recv(1024)  # take the start of the response, then read nothing more
        time.sleep(3.0)  # longer than the 1 s timeout
    client.close()
    assert "response for" in caplog.text and "stopped after" in caplog.text


def test_each_finished_analysis_logs_its_report_size_and_any_limits(caplog) -> None:
    limited = {"arch_insights": {"analysis_provenance": {"report_limits": {"connections": {"total": 186742, "listed": 20000}, "devices": {"total": 90001, "listed": 5000}}}}}
    with caplog.at_level(logging.INFO, logger="elevadr.server"):
        server._log_report_delivery("job9", "flood.pcap", limited)
    record = caplog.records[-1]
    assert record.levelno == logging.WARNING  # limited reports are worth seeing in the backend console
    assert "flood.pcap" in record.getMessage() and "long lists limited" in record.getMessage()
    assert "connections 20,000 of 186,742" in record.getMessage() and "devices 5,000 of 90,001" in record.getMessage()


def test_an_ordinary_report_is_logged_quietly_and_a_huge_one_loudly(caplog) -> None:
    with caplog.at_level(logging.INFO, logger="elevadr.server"):
        server._log_report_delivery("job1", "small.pcap", {"arch_insights": {"analysis_provenance": {}}})
        quiet = caplog.records[-1]
        server._log_report_delivery("job2", "huge.pcap", {"blob": "x" * 30_000_000})
        loud = caplog.records[-1]
    assert quiet.levelno == logging.INFO and "the report is 0.0 MB" in quiet.getMessage()
    assert loud.levelno == logging.WARNING and "still very large for a browser" in loud.getMessage()


def test_a_report_that_cannot_be_measured_never_fails_the_analysis() -> None:
    server._log_report_delivery("job3", "odd.pcap", {"arch_insights": {"analysis_provenance": {"report_limits": {"connections": "not a mapping"}}}})


def test_a_context_that_does_not_match_the_capture_is_called_out_in_the_console(caplog) -> None:
    def report(hosts: int, inventory_only: int) -> dict:
        return {"modules": {"device_panel": {"hosts": hosts, "inventory_only_hosts": inventory_only}}, "arch_insights": {"analysis_provenance": {}}}

    with caplog.at_level(logging.INFO, logger="elevadr.server"):
        server._log_report_delivery("job4", "small.pcap", report(10135, 10123))
        mismatch = caplog.records[-1]
        server._log_report_delivery("job5", "fine.pcap", report(100, 10))
        fine = caplog.records[-1]
        server._log_report_delivery("job6", "older.pcap", {"modules": {"device_panel": {"hosts": 50}}, "arch_insights": {"analysis_provenance": {}}})
        older = caplog.records[-1]
    assert mismatch.levelno == logging.WARNING
    assert "10,123 of 10,135 hosts exist only in the Detection Context asset list" in mismatch.getMessage()
    assert fine.levelno == logging.INFO and "Detection Context" not in fine.getMessage()
    assert older.levelno == logging.INFO and "Detection Context" not in older.getMessage()  # reports without the split say nothing
