from __future__ import annotations

import http.client
import io
import threading
import types
from http.server import ThreadingHTTPServer

import pytest

from backend.integration import http_reference_server as server


def _parse(raw_headers: dict[str, str], method: str = "GET", target: str = "/health"):
    """Drive the real parse_request() with a hand-built request; return (accepted, response bytes)."""
    handler = object.__new__(server.Handler)
    handler.raw_requestline = f"{method} {target} HTTP/1.1\r\n".encode()
    handler.rfile = io.BytesIO("".join(f"{k}: {v}\r\n" for k, v in raw_headers.items()).encode() + b"\r\n")
    handler.wfile = io.BytesIO()
    handler.client_address = ("127.0.0.1", 0)
    handler.server = types.SimpleNamespace()
    handler.log_message = lambda *a, **k: None  # type: ignore[method-assign]
    accepted = handler.parse_request()
    return accepted, handler.wfile.getvalue()


@pytest.fixture(autouse=True)
def _default_allowed_hosts(monkeypatch):
    monkeypatch.setattr(server, "_ALLOWED_HOSTS", server._LOOPBACK_HOSTNAMES)
    monkeypatch.setattr(server, "_AUTH_SERVICE", None)


# ---- Host header (DNS rebinding) --------------------------------------------------------------

@pytest.mark.parametrize("host", [
    "127.0.0.1:8765", "127.0.0.1", "localhost:8765", "LOCALHOST", "[::1]:8765", "[::1]", "127.5.5.5:8765",
])
def test_loopback_hosts_are_accepted(host) -> None:
    assert server._host_allowed(host) is True


@pytest.mark.parametrize("host", [
    "evil.example", "evil.example:8765", "127.0.0.1.evil.example", "localhost.evil.example",
    "", None, "127.0.0.1@evil.example", "evil.example@127.0.0.1", "127.0.0.1:99999999",
    "a b", "evil.example/127.0.0.1", "10.0.0.5:8765", "0.0.0.0:8765", "localhost.",
])
def test_other_hosts_are_rejected(host) -> None:
    assert server._host_allowed(host) is False


def test_a_rebinding_style_request_is_refused_with_403() -> None:
    accepted, response = _parse({"Host": "evil.example:8765"})
    assert accepted is False and b" 403 " in response.split(b"\r\n")[0]


def test_a_request_without_a_host_header_is_refused() -> None:
    accepted, response = _parse({})
    assert accepted is False and b" 403 " in response.split(b"\r\n")[0]


def test_normal_loopback_requests_pass() -> None:
    assert _parse({"Host": "127.0.0.1:8765"})[0] is True


def test_configured_hosts_and_the_bound_address_are_added(monkeypatch) -> None:
    allowed = server._configure_allowed_hosts("192.168.1.5", "Ops.Example, [fe80::1] ,,bad host")
    assert {"localhost", "127.0.0.1", "192.168.1.5", "ops.example", "fe80::1"} <= allowed
    assert "bad host" not in allowed and "bad" not in allowed
    assert server._host_allowed("192.168.1.5:8765") and server._host_allowed("ops.example")
    assert not server._host_allowed("10.9.9.9")


def test_wildcard_bind_addresses_are_not_whitelisted() -> None:
    allowed = server._configure_allowed_hosts("0.0.0.0")
    assert "0.0.0.0" not in allowed and allowed == server._LOOPBACK_HOSTNAMES
    assert "::" not in server._configure_allowed_hosts("::")


# ---- Origin (cross-site request forgery) -----------------------------------------------------------

GOOD = {"Host": "127.0.0.1:8765"}


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE"])
def test_state_changing_requests_from_foreign_origins_are_refused(method) -> None:
    for origin in ("https://evil.example", "null", "http://127.0.0.1:5174", "http://localhost.evil.example:5173"):
        accepted, response = _parse({**GOOD, "Origin": origin}, method=method, target="/api/v1/pcap-analysis")
        assert accepted is False, (method, origin)
        assert b" 403 " in response.split(b"\r\n")[0]


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE"])
def test_state_changing_requests_from_the_app_origin_pass(method) -> None:
    for origin in ("http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:5173/"):
        assert _parse({**GOOD, "Origin": origin}, method=method)[0] is True, (method, origin)


def test_requests_without_an_origin_pass_so_scripts_and_curl_keep_working() -> None:
    assert _parse(GOOD, method="POST", target="/auth/login")[0] is True


def test_reads_and_preflights_are_not_blocked_by_the_origin_rule() -> None:
    # Cross-origin *reads* are stopped by CORS (no Allow-Origin header) and the Host check; preflights must reach
    # the handler so the browser sees a refusal there.
    assert _parse({**GOOD, "Origin": "https://evil.example"}, method="GET")[0] is True
    assert _parse({**GOOD, "Origin": "https://evil.example"}, method="OPTIONS", target="/auth/login")[0] is True


def test_the_origin_allow_list_follows_the_cors_setting(monkeypatch) -> None:
    config = types.SimpleNamespace(cors_origins=("https://ops.example",))
    monkeypatch.setattr(server, "_AUTH_SERVICE", types.SimpleNamespace(config=config))
    assert _parse({**GOOD, "Origin": "https://ops.example"}, method="POST")[0] is True
    assert _parse({**GOOD, "Origin": "http://127.0.0.1:5173"}, method="POST")[0] is False


# ---- the real server -----------------------------------------------------------------------------------

def _request(port: int, method: str, path: str, headers: dict[str, str], body: bytes | None = None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders(body)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def test_real_server_blocks_rebinding_and_forged_posts_but_serves_the_app() -> None:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        # the legitimate paths still work
        assert _request(port, "GET", "/health", {"Host": f"127.0.0.1:{port}"})[0] == 200
        assert _request(port, "GET", "/health", {"Host": f"localhost:{port}", "Origin": "http://localhost:5173"})[0] == 200
        # DNS rebinding: the attacker's name resolves to 127.0.0.1 but the browser sends the attacker's Host
        assert _request(port, "GET", "/health", {"Host": f"rebind.example:{port}"})[0] == 403
        # forged cross-site POST (what a malicious page could submit in anonymous mode)
        forged = {"Host": f"127.0.0.1:{port}", "Origin": "https://evil.example", "Content-Type": "application/json"}
        assert _request(port, "POST", "/auth/login", forged, b"{}")[0] == 403
        # the same request from the app's own origin reaches the handler (503 here only because no auth service is configured)
        genuine = {**forged, "Origin": "http://127.0.0.1:5173"}
        assert _request(port, "POST", "/auth/login", genuine, b"{}")[0] == 503
        # refusals still carry the security headers
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.putrequest("GET", "/health", skip_host=True)
        connection.putheader("Host", "rebind.example")
        connection.endheaders()
        reply = connection.getresponse()
        reply.read()
        assert reply.status == 403 and reply.getheader("X-Content-Type-Options") == "nosniff"
        connection.close()
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_anonymous_mode_warning_is_explicit() -> None:
    text = server._ANONYMOUS_MODE_WARNING
    assert "authentication is disabled" in text and "full access" in text
