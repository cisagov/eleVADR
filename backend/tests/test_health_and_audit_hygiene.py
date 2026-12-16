from __future__ import annotations

import hashlib
import types
from unittest.mock import patch

from backend.auth.models import AuthPrincipal
from backend.auth.service import AuthenticationService
from backend.integration import http_reference_server as server


def _config(enabled: bool) -> types.SimpleNamespace:
    return types.SimpleNamespace(enabled=enabled, cors_origins=("http://127.0.0.1:5173",), jwt_expire_minutes=60)


# ---- F-12: /health --------------------------------------------------------------------------------

def _health_response(monkeypatch, *, enabled: bool, authorization: str | None):
    principals = {"Bearer good": AuthPrincipal("u1", "alice", True, "analyst")}

    def current_principal(value):
        if not enabled:
            return AuthPrincipal(None, "anonymous", False, "anonymous")
        if value not in principals:
            raise PermissionError("Authentication required")
        return principals[value]

    service = types.SimpleNamespace(config=_config(enabled), current_principal=current_principal)
    monkeypatch.setattr(server, "_AUTH_SERVICE", service)
    handler = object.__new__(server.Handler)
    handler.path = server.HEALTH_PATH
    handler.headers = {"Authorization": authorization} if authorization else {}
    responses: list[tuple[int, dict]] = []
    handler._json = lambda status, payload, extra_headers=None: responses.append((status, payload))
    with patch("backend.runtime.zeek_runtime.describe_zeek_runtime", return_value="Docker (zeek/zeek:9.0.0)"):
        handler.do_GET()
    return responses[-1]


def test_unauthenticated_callers_only_learn_that_the_server_is_up(monkeypatch) -> None:
    status, payload = _health_response(monkeypatch, enabled=True, authorization=None)
    assert status == 200 and payload == {"status": "ok"}


def test_an_invalid_token_gets_no_more_than_an_anonymous_caller(monkeypatch) -> None:
    status, payload = _health_response(monkeypatch, enabled=True, authorization="Bearer forged")
    assert status == 200 and payload == {"status": "ok"}


def test_signed_in_users_see_the_diagnostics(monkeypatch) -> None:
    status, payload = _health_response(monkeypatch, enabled=True, authorization="Bearer good")
    assert status == 200
    assert payload["status"] == "ok" and payload["detectorModules"] == 75
    assert payload["zeekRuntime"] == "Docker (zeek/zeek:9.0.0)" and "authentication" in payload


def test_with_authentication_disabled_nothing_changes(monkeypatch) -> None:
    status, payload = _health_response(monkeypatch, enabled=False, authorization=None)
    assert status == 200 and payload["detectorModules"] == 75


def test_the_public_payload_contains_no_environment_details() -> None:
    text = str(server.public_health_payload()).lower()
    assert server.public_health_payload() == {"status": "ok"}
    assert "zeek" not in text and "docker" not in text and "auth" not in text


# ---- F-13: failed-login audit -------------------------------------------------------------------------

class _Users:
    def __init__(self, names):
        self.names = {name.lower() for name in names}

    def username_exists(self, username):
        return username.strip().lower() in self.names


def _failed_login(monkeypatch, typed: str, users=("alice",)):
    class Auth(AuthenticationService):
        def login(self, username, password):
            raise PermissionError("Invalid username or password")

    service = Auth(types.SimpleNamespace(enabled=True, jwt_expire_minutes=60, cors_origins=()), _Users(users))
    monkeypatch.setattr(server, "_AUTH_SERVICE", service)
    server._LOGIN_FAILURES.clear()
    audited: list[tuple] = []
    monkeypatch.setattr(server, "_audit", lambda *args, **kwargs: audited.append(args))
    handler = object.__new__(server.Handler)
    handler.path = server.AUTH_LOGIN_PATH
    handler.headers = {"Content-Length": "2"}
    handler.client_address = ("127.0.0.1", 5000)
    handler._read_json = lambda: {"username": typed, "password": "irrelevant"}
    responses: list[tuple[int, object]] = []
    handler._json = lambda status, payload, extra_headers=None: responses.append((status, payload))
    handler.do_POST()
    server._LOGIN_FAILURES.clear()
    return responses[-1], audited


def test_a_real_account_name_is_recorded_so_attacks_on_it_are_visible(monkeypatch) -> None:
    (status, _payload), audited = _failed_login(monkeypatch, "Alice")
    assert status == 401
    action, result, _principal, target_type, target, metadata = audited[0]
    assert (action, result, target_type, target) == ("auth.login", "failure", "user", "Alice")
    assert metadata == {"username": "Alice"}


def test_something_that_is_not_an_account_is_never_stored_as_typed(monkeypatch) -> None:
    typed = "My$ecretPassw0rd!typedByMistake"
    (status, _payload), audited = _failed_login(monkeypatch, typed)
    assert status == 401
    action, result, _principal, _type, target, metadata = audited[0]
    digest = hashlib.sha256(typed.lower().encode()).hexdigest()[:16]
    assert target == f"unknown:{digest}"
    assert metadata == {"usernameSha256": digest, "usernameLength": len(typed)}
    assert typed not in repr(audited) and typed.partition("$")[2][:5] not in repr(audited)


def test_the_same_wrong_name_hashes_the_same_so_repeats_can_be_correlated(monkeypatch) -> None:
    first = _failed_login(monkeypatch, "Mallory")[1][0][4]
    second = _failed_login(monkeypatch, " mallory ")[1][0][4]
    assert first == second and first.startswith("unknown:")


def test_a_store_that_cannot_tell_is_treated_as_unknown_not_as_known() -> None:
    service = AuthenticationService(types.SimpleNamespace(enabled=True), object())
    assert service.account_exists("anyone") is False


def test_a_failing_lookup_does_not_break_the_login_response(monkeypatch) -> None:
    class Broken(_Users):
        def username_exists(self, username):
            raise RuntimeError("database down")

    class Auth(AuthenticationService):
        def login(self, username, password):
            raise PermissionError("Invalid username or password")

    monkeypatch.setattr(server, "_AUTH_SERVICE", Auth(types.SimpleNamespace(enabled=True, jwt_expire_minutes=60, cors_origins=()), Broken([])))
    target, metadata = server._failed_login_audit_fields("whoever")
    assert target.startswith("unknown:") and "username" not in metadata
