from __future__ import annotations

import io
import types

from backend.integration import http_reference_server as server
from backend.runtime import zeek_runtime


class _NeverRead:
    """rfile that fails the test if the server tries to read the body."""

    def read(self, _size: int = -1) -> bytes:
        raise AssertionError("the body must not be read once the limit is exceeded")


class _Stalled:
    """rfile simulating a client that stops sending (socket timeout)."""

    def read(self, _size: int = -1) -> bytes:
        raise TimeoutError("timed out")


def _login_handler(monkeypatch, body_length: int, rfile) -> tuple[server.Handler, list[tuple[int, object]]]:
    monkeypatch.setattr(server, "_AUTH_SERVICE", types.SimpleNamespace(config=types.SimpleNamespace(enabled=True)))
    handler = object.__new__(server.Handler)
    handler.path = server.AUTH_LOGIN_PATH
    handler.headers = {"Content-Length": str(body_length)}
    handler.rfile = rfile
    responses: list[tuple[int, object]] = []
    handler._json = lambda status, payload, extra_headers=None: responses.append((status, payload))
    return handler, responses


# ---- F-07: nested JSON -----------------------------------------------------

def test_deeply_nested_json_is_a_value_error_not_recursion_error() -> None:
    try:
        server._strict_json_loads(b"[" * 200000)
    except ValueError as exc:
        assert "nesting" in str(exc)
    else:
        raise AssertionError("expected ValueError")
    assert server._strict_json_loads(b'{"a":[1,2,{"b":null}]}') == {"a": [1, 2, {"b": None}]}
    try:
        server._strict_json_loads(b'{"x": NaN}')
    except ValueError:
        pass
    else:
        raise AssertionError("NaN must still be rejected")


def test_unauthenticated_login_with_nested_body_gets_a_400(monkeypatch) -> None:
    body = b"[" * 20000  # under the 64 KB cap but far beyond the recursion limit
    handler, responses = _login_handler(monkeypatch, len(body), io.BytesIO(body))
    handler.do_POST()
    status, payload = responses[-1]
    assert status == 400 and payload["error"] == "invalid_request"


# ---- F-06: body caps and slow clients ----------------------------------------

def test_body_limit_depends_on_the_endpoint() -> None:
    small = server.MAX_AUTH_JSON_BYTES
    assert small == 64 * 1024
    for path in (server.AUTH_LOGIN_PATH, server.AUTH_PASSWORD_PATH, server.AUTH_RENEW_PATH, server.USERS_PATH,
                 f"{server.USERS_PATH}/abc123", f"{server.STORAGE_PATH}/cleanup", server.AUTH_LOGIN_PATH + "?x=1"):
        assert server._json_body_limit_for(path) == small, path
    for path in (server.CONTEXT_PROFILES_PATH, f"{server.REPORTS_PATH}/r1/notes", server.ANALYSIS_PATH):
        assert server._json_body_limit_for(path) == server.MAX_JSON_REQUEST_BYTES, path


def test_oversized_login_body_is_rejected_without_being_read(monkeypatch) -> None:
    handler, responses = _login_handler(monkeypatch, server.MAX_AUTH_JSON_BYTES + 1, _NeverRead())
    handler.do_POST()
    status, payload = responses[-1]
    assert status == 400 and payload["error"] == "invalid_request"


def test_stalled_login_body_becomes_a_400(monkeypatch) -> None:
    handler, responses = _login_handler(monkeypatch, 100, _Stalled())
    handler.do_POST()
    status, payload = responses[-1]
    assert status == 400 and "in time" in payload["message"]


def test_stalled_multipart_upload_becomes_a_value_error() -> None:
    try:
        server._parse_multipart_stream(_Stalled(), 10, "multipart/form-data; boundary=x")
    except ValueError as exc:
        assert "in time" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_handler_drops_silent_clients() -> None:
    assert 0 < server.Handler.timeout <= 120


# ---- F-14: assert replaced by explicit errors --------------------------------

def test_docker_runtime_without_image_raises_runtime_error() -> None:
    runtime = zeek_runtime.ZeekRuntime(kind="docker", command=("docker",))
    for call in (
        lambda: zeek_runtime._ensure_docker_image(runtime, None),
        lambda: zeek_runtime._docker_image_available(runtime),
        lambda: zeek_runtime._run_docker(runtime, None, None, None),
    ):
        try:
            call()
        except RuntimeError as exc:
            assert "no Zeek image" in str(exc)
        else:
            raise AssertionError("expected RuntimeError")
