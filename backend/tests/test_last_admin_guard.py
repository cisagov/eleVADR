from __future__ import annotations

from dataclasses import dataclass

import pytest

from backend.auth.models import AuthPrincipal
from backend.auth.service import LAST_ADMIN_MESSAGE, AuthenticationService
from backend.integration import http_reference_server as server


@dataclass
class Config:
    enabled: bool = True
    jwt_secret: str = "x" * 32
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60


class Store:
    """Minimal user store; ``on_update`` lets a test inject a concurrent change."""

    def __init__(self, users: dict[str, tuple[str, bool]], on_update=None) -> None:
        self.users = {uid: {"id": uid, "username": uid, "role": role, "disabled": disabled} for uid, (role, disabled) in users.items()}
        self.on_update = on_update
        self.update_calls: list[str] = []

    def list_users(self):
        return [dict(user) for user in self.users.values()]

    def update_user(self, uid, *, role=None, disabled=None):
        self.update_calls.append(uid)
        user = self.users.get(uid)
        if user is None:
            return None
        if role is not None:
            user["role"] = role
        if disabled is not None:
            user["disabled"] = disabled
        if self.on_update:
            self.on_update(self)
        return dict(user)


def _service(users, **kwargs):
    store = Store(users, **kwargs)
    return AuthenticationService(Config(), store), store


def _admin(uid: str) -> AuthPrincipal:
    return AuthPrincipal(uid, uid, True, "admin")


def test_the_sole_administrator_cannot_demote_themselves() -> None:
    service, store = _service({"a": ("admin", False), "u": ("analyst", False)})
    with pytest.raises(ValueError, match="At least one active administrator"):
        service.update_user(_admin("a"), "a", role="analyst")
    assert store.users["a"]["role"] == "admin"
    assert store.update_calls == [], "refused up front: the demotion must never be applied, even briefly"


def test_a_sole_administrator_still_cannot_disable_themselves() -> None:
    service, _ = _service({"a": ("admin", False)})
    with pytest.raises(ValueError, match="own active account"):
        service.update_user(_admin("a"), "a", disabled=True)


def test_an_administrator_can_step_down_when_another_active_one_remains() -> None:
    service, store = _service({"a": ("admin", False), "b": ("admin", False)})
    assert service.update_user(_admin("a"), "a", role="analyst")["role"] == "analyst"
    assert store.users["b"]["role"] == "admin"
    # now b is the last one
    with pytest.raises(ValueError, match="At least one active administrator"):
        service.update_user(_admin("b"), "b", role="read_only")


def test_a_disabled_administrator_does_not_count() -> None:
    service, store = _service({"a": ("admin", False), "b": ("admin", True)})
    with pytest.raises(ValueError, match="At least one active administrator"):
        service.update_user(_admin("a"), "a", role="analyst")
    assert store.users["a"]["role"] == "admin"


def test_administrators_can_manage_other_users_freely() -> None:
    service, store = _service({"a": ("admin", False), "b": ("admin", False), "u": ("analyst", False)})
    assert service.update_user(_admin("a"), "b", disabled=True)["disabled"] is True       # a remains
    assert service.update_user(_admin("a"), "u", role="admin")["role"] == "admin"          # promotion
    assert service.update_user(_admin("a"), "u", role="read_only")["role"] == "read_only"
    assert service.update_user(_admin("a"), "a", role="admin")["role"] == "admin"          # no-op
    assert service.update_user(_admin("a"), "a", disabled=False)["disabled"] is False      # no-op
    assert store.users["a"]["role"] == "admin"


def test_unknown_users_are_reported_as_missing_not_as_errors() -> None:
    service, _ = _service({"a": ("admin", False)})
    assert service.update_user(_admin("a"), "ghost", role="analyst") is None


def test_non_administrators_are_still_refused() -> None:
    service, _ = _service({"a": ("admin", False), "u": ("analyst", False)})
    with pytest.raises(PermissionError):
        service.update_user(AuthPrincipal("u", "u", True, "analyst"), "a", role="analyst")


def test_simultaneous_demotions_cannot_leave_zero_administrators() -> None:
    """Two admins demote each other at the same moment; both pass the pre-check."""

    def other_request_lands(store: Store) -> None:
        # while the first update is in flight, the other administrator's demotion is applied too
        store.users["b"]["role"] = "analyst"
        store.on_update = None

    service, store = _service({"a": ("admin", False), "b": ("admin", False)}, on_update=other_request_lands)
    with pytest.raises(ValueError, match="At least one active administrator"):
        service.update_user(_admin("b"), "a", role="analyst")
    assert [u for u in store.users.values() if u["role"] == "admin"], "an administrator must remain"
    assert store.users["a"]["role"] == "admin", "the change that caused the problem is undone"


def test_http_layer_reports_the_refusal_as_a_400_without_auditing_a_success(monkeypatch) -> None:
    service, store = _service({"a": ("admin", False)})
    monkeypatch.setattr(server, "_AUTH_SERVICE", service)
    audited: list[tuple] = []
    monkeypatch.setattr(server, "_audit", lambda *a, **k: audited.append(a))
    handler = object.__new__(server.Handler)
    handler.path = f"{server.USERS_PATH}/a"
    handler._require_authenticated_request = lambda: True
    handler._current_principal = lambda: _admin("a")
    handler._read_json = lambda: {"role": "analyst"}
    responses: list[tuple[int, object]] = []
    handler._json = lambda status, payload, extra_headers=None: responses.append((status, payload))

    handler.do_PATCH()

    status, payload = responses[-1]
    assert status == 400 and payload["error"] == "invalid_user_update"
    assert payload["message"] == LAST_ADMIN_MESSAGE
    assert audited == [] and store.users["a"]["role"] == "admin"
