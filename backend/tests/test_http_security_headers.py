from __future__ import annotations

import io

from backend.integration import http_reference_server as server


def _handler() -> tuple[server.Handler, io.BytesIO]:
    handler = object.__new__(server.Handler)
    handler.wfile = io.BytesIO()
    handler.headers = {}
    handler.client_address = ("127.0.0.1", 0)
    handler.request_version = "HTTP/1.1"
    handler.requestline = "GET / HTTP/1.1"
    handler.command = "GET"
    handler.log_message = lambda *args, **kwargs: None  # type: ignore[method-assign]
    return handler, handler.wfile


def _parse(raw: bytes) -> tuple[str, dict[str, list[str]]]:
    head, _, _ = raw.partition(b"\r\n\r\n")
    status, *lines = head.decode("latin1").split("\r\n")
    headers: dict[str, list[str]] = {}
    for line in lines:
        name, _, value = line.partition(":")
        headers.setdefault(name.strip().lower(), []).append(value.strip())
    return status, headers


def test_json_responses_carry_security_headers_exactly_once() -> None:
    handler, out = _handler()
    handler._json(200, {"ok": True})
    status, headers = _parse(out.getvalue())
    assert status.endswith("200 OK")
    assert headers["x-content-type-options"] == ["nosniff"]
    assert headers["cache-control"] == ["no-store"]
    assert headers["x-frame-options"] == ["DENY"]
    assert headers["referrer-policy"] == ["no-referrer"]
    assert headers["content-security-policy"] == ["default-src 'none'; frame-ancestors 'none'"]


def test_throttled_login_uses_common_path_with_retry_after() -> None:
    handler, out = _handler()
    handler._json(429, {"error": "login_throttled"}, {"Retry-After": "30"})
    status, headers = _parse(out.getvalue())
    assert "429" in status
    assert headers["retry-after"] == ["30"]
    assert headers["cache-control"] == ["no-store"]


def test_builtin_error_pages_also_get_headers() -> None:
    handler, out = _handler()
    handler.send_error(400, "bad")
    _status, headers = _parse(out.getvalue())
    assert headers["x-content-type-options"] == ["nosniff"]
    assert headers["cache-control"] == ["no-store"]


def test_server_header_does_not_leak_names_or_python_version() -> None:
    handler, out = _handler()
    handler._json(200, {})
    _status, headers = _parse(out.getvalue())
    value = headers["server"][0]
    assert value == "eleVADR"
    assert "bryan" not in value.lower() and "python" not in value.lower()
