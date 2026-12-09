from __future__ import annotations

import gzip
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from backend.auth.config import AuthConfig
from backend.auth.models import ANONYMOUS_PRINCIPAL
from backend.integration import http_reference_server as server


class _OpenAuth:
    config = AuthConfig(enabled=False, jwt_secret="")

    def current_principal(self, authorization):
        return ANONYMOUS_PRINCIPAL


def _job(job_id: str, result: dict) -> dict:
    return {"ownerId": None, "jobId": job_id, "status": "completed", "result": result, "createdAt": 0, "updatedAt": 0}


@pytest.fixture()
def port(monkeypatch):
    """The real handler serving one large (repetitive, like a report) and one tiny finished job."""
    monkeypatch.setattr(server, "_AUTH_SERVICE", _OpenAuth())
    big = {"findings": [{"title": "Repeated finding", "devices": ["10.0.0.1", "10.0.0.2"], "n": i % 7} for i in range(4000)]}
    server._ANALYSIS_JOBS["big"] = _job("big", big)
    server._ANALYSIS_JOBS["small"] = _job("small", {"ok": True})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        server._ANALYSIS_JOBS.pop("big", None)
        server._ANALYSIS_JOBS.pop("small", None)


def _get(port: int, job: str, accept_encoding: str | None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    headers = {"Accept-Encoding": accept_encoding} if accept_encoding is not None else {}
    connection.request("GET", f"{server.PCAP_PATH}/{job}", headers=headers)
    response = connection.getresponse()
    body = response.read()  # http.client never decompresses on its own
    connection.close()
    return response, body


def test_large_json_is_gzipped_for_clients_that_accept_it(port) -> None:
    plain_response, plain = _get(port, "big", None)
    gz_response, compressed = _get(port, "big", "gzip, deflate")

    assert plain_response.getheader("Content-Encoding") is None
    assert gz_response.getheader("Content-Encoding") == "gzip"
    assert gz_response.getheader("Content-Type") == "application/json"
    assert "Accept-Encoding" in (gz_response.getheader("Vary") or "")
    # Content-Length must describe the bytes actually sent (the compressed body).
    assert int(gz_response.getheader("Content-Length")) == len(compressed)
    assert len(compressed) < len(plain) / 5
    # Same JSON either way.
    assert json.loads(gzip.decompress(compressed)) == json.loads(plain)


def test_clients_that_do_not_accept_gzip_get_the_plain_body(port) -> None:
    for header in (None, "identity", "deflate", "br", "gzip;q=0", "*;q=0"):
        response, body = _get(port, "big", header)
        assert response.getheader("Content-Encoding") is None, header
        assert int(response.getheader("Content-Length")) == len(body), header
        assert json.loads(body)["status"] == "completed", header


def test_small_responses_are_not_compressed(port) -> None:
    response, body = _get(port, "small", "gzip")
    assert response.getheader("Content-Encoding") is None
    assert response.getheader("Vary") is None
    assert json.loads(body)["jobId"] == "small"


def test_security_headers_survive_compression(port) -> None:
    response, _ = _get(port, "big", "gzip")
    assert response.getheader("Cache-Control") == "no-store"
    assert response.getheader("X-Content-Type-Options") == "nosniff"
    assert "default-src 'none'" in (response.getheader("Content-Security-Policy") or "")


def test_compression_can_be_turned_off(port, monkeypatch) -> None:
    monkeypatch.setattr(server, "RESPONSE_GZIP_LEVEL", 0)
    response, body = _get(port, "big", "gzip")
    assert response.getheader("Content-Encoding") is None
    assert response.getheader("Vary") is None
    assert json.loads(body)["status"] == "completed"


@pytest.mark.parametrize(
    "header, expected",
    [
        (None, False), ("", False), ("gzip", True), ("GZIP", True), ("x-gzip", True), ("gzip, deflate, br", True),
        ("deflate", False), ("identity", False), ("*", True), ("*;q=0", False), ("gzip;q=0", False),
        ("gzip;q=0, *", False), ("gzip;q=0.5", True), ("gzip;q=abc", False), ("br;q=1.0, gzip;q=0.1", True),
    ],
)
def test_accept_encoding_parsing(header, expected) -> None:
    assert server._accepts_gzip(header) is expected


def test_encoder_skips_small_bodies_and_bodies_that_would_not_shrink(monkeypatch) -> None:
    small = b"x" * (server.RESPONSE_GZIP_MIN_BYTES - 1)
    assert server._encode_json_body(small, "gzip", level=5) == (small, False)

    big = b'{"a":"' + b"y" * 50_000 + b'"}'
    encoded, is_gzip = server._encode_json_body(big, "gzip", level=5)
    assert is_gzip and gzip.decompress(encoded) == big

    monkeypatch.setattr(server.gzip, "compress", lambda data, **kwargs: data + b"extra")
    assert server._encode_json_body(big, "gzip", level=5) == (big, False)


def test_gzip_level_setting() -> None:
    assert server._read_gzip_level({}) == server.DEFAULT_RESPONSE_GZIP_LEVEL
    assert server._read_gzip_level({"ELEVADR_RESPONSE_GZIP_LEVEL": "0"}) == 0
    assert server._read_gzip_level({"ELEVADR_RESPONSE_GZIP_LEVEL": " 9 "}) == 9
    for bad in ("10", "-1", "fast", "1.5"):
        assert server._read_gzip_level({"ELEVADR_RESPONSE_GZIP_LEVEL": bad}) == server.DEFAULT_RESPONSE_GZIP_LEVEL
