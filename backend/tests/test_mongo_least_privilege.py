from __future__ import annotations

import os
from pathlib import Path

import pytest

from backend.auth import local_runtime as lr
from backend.auth.env_runner import NOT_EXPORTED, apply_platform_env

ROOT = Path(__file__).resolve().parents[2]


# ---- a fake MongoDB server -------------------------------------------------------

class Unauthorized(Exception):
    code = 13


class FakeServer:
    """Just enough MongoDB behavior to exercise provisioning end to end."""

    def __init__(self, *, app_can_read_admin: bool = False, probe_fails: bool = False, root_ok: bool = True) -> None:
        self.users: dict[str, dict] = {}
        self.app_can_read_admin = app_can_read_admin
        self.probe_fails = probe_fails
        self.root_ok = root_ok
        self.uris: list[str] = []
        self.commands: list[tuple] = []
        self.closed = 0

    def factory(self, uri: str, **_kwargs):
        self.uris.append(uri)
        return _Conn(self, is_root="authSource=admin" in uri)


class _Conn:
    def __init__(self, server: FakeServer, is_root: bool) -> None:
        self.server, self.is_root = server, is_root
        self.admin = _DB(self, "admin")

    def __getitem__(self, name: str) -> _DB:
        return _DB(self, name)

    def close(self) -> None:
        self.server.closed += 1


class _DB:
    def __init__(self, conn: _Conn, name: str) -> None:
        self.conn, self.name = conn, name

    def __getitem__(self, collection: str) -> _Coll:
        return _Coll(self.conn, self.name, collection)

    def command(self, name: str, *args, **kwargs):
        server = self.conn.server
        if name == "ping":
            return {"ok": 1}
        if not self.conn.is_root:
            raise Unauthorized("not authorized")
        if not server.root_ok:
            raise Unauthorized("authentication failed")
        server.commands.append((name, args, kwargs))
        if name == "usersInfo":
            return {"users": [server.users[args[0]]] if args[0] in server.users else []}
        if name in ("createUser", "updateUser"):
            server.users[args[0]] = {"user": args[0], **kwargs}
            return {"ok": 1}
        raise AssertionError(f"unexpected command {name}")

    def list_collection_names(self) -> list[str]:
        return []


class _Coll:
    def __init__(self, conn: _Conn, db: str, name: str) -> None:
        self.conn, self.db, self.name = conn, db, name

    def find_one(self, *_a, **_k):
        if (self.db, self.name) == ("admin", "system.users"):
            if self.conn.server.app_can_read_admin or self.conn.is_root:
                return {"user": "someone"}
            raise Unauthorized("not authorized on admin")
        return None

    def insert_one(self, *_a, **_k):
        if self.conn.server.probe_fails:
            raise Unauthorized("insert denied")

    def create_index(self, *_a, **_k):
        return "idx"

    def delete_one(self, *_a, **_k):
        return None

    def drop(self) -> None:
        return None


def _env(tmp_path: Path, **extra: str) -> Path:
    path = tmp_path / ".elevadr-platform.env"
    values = {
        "ELEVADR_MONGO_ROOT_USERNAME": "elevadr_root",
        "ELEVADR_MONGO_ROOT_PASSWORD": "RootPw123",
        "ELEVADR_MONGO_PORT": "27017",
        "ELEVADR_MONGODB_URI": lr.build_mongodb_uri("elevadr_root", "RootPw123"),
        "ELEVADR_MONGODB_DATABASE": "elevadr",
        "ELEVADR_AUTH_ENABLED": "true",
        "ELEVADR_JWT_SECRET": "j" * 64,
        **extra,
    }
    path.write_text("# header comment\n" + "\n".join(f"{k}={v}" for k, v in values.items()) + "\n", encoding="utf-8")
    return path


# ---- environment generation ----------------------------------------------------------

def test_new_environment_uses_the_application_user_not_root() -> None:
    text = lr.render_env("elevadr_root", "RootPw123", "x" * 64, 27017, app_username="elevadr_app", app_password="AppPw456")
    values = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
    assert values["ELEVADR_MONGO_APP_USERNAME"] == "elevadr_app"
    uri = values["ELEVADR_MONGODB_URI"]
    assert uri.startswith("mongodb://elevadr_app:AppPw456@127.0.0.1:27017/elevadr?")
    assert "authSource=elevadr" in uri and "RootPw123" not in uri and "elevadr_root" not in uri
    assert values["ELEVADR_MONGO_ROOT_PASSWORD"] == "RootPw123"  # still needed by docker compose


def test_environment_without_app_credentials_keeps_the_legacy_root_uri() -> None:
    text = lr.render_env("elevadr_root", "RootPw123", "x" * 64, 27017)
    assert "authSource=admin" in text and "ELEVADR_MONGO_APP_USERNAME" not in text


def test_write_env_generates_distinct_random_app_and_root_secrets(tmp_path) -> None:
    target = tmp_path / ".elevadr-platform.env"
    lr.write_env(target)
    values = lr.load_env(target)
    assert values["ELEVADR_MONGO_APP_PASSWORD"] != values["ELEVADR_MONGO_ROOT_PASSWORD"]
    assert len(values["ELEVADR_MONGO_APP_PASSWORD"]) >= 40
    assert values["ELEVADR_MONGO_ROOT_PASSWORD"] not in values["ELEVADR_MONGODB_URI"]


def test_update_env_values_replaces_appends_and_preserves_everything_else(tmp_path) -> None:
    path = _env(tmp_path)
    lr.update_env_values(path, {"ELEVADR_AUTH_ENABLED": "false", "NEW_KEY": "new"})
    text = path.read_text(encoding="utf-8")
    assert "# header comment" in text and "ELEVADR_AUTH_ENABLED=false" in text and "NEW_KEY=new" in text
    assert text.count("ELEVADR_AUTH_ENABLED") == 1
    assert "ELEVADR_JWT_SECRET=" + "j" * 64 in text
    assert not list(tmp_path.glob(".elevadr-env-*.tmp"))


def test_backend_process_never_receives_the_root_credentials(tmp_path, monkeypatch) -> None:
    path = _env(tmp_path, ELEVADR_MONGO_APP_USERNAME="elevadr_app")
    for key in NOT_EXPORTED:
        monkeypatch.delenv(key, raising=False)
    assert apply_platform_env(path) is True
    assert "ELEVADR_MONGO_ROOT_PASSWORD" not in os.environ and "ELEVADR_MONGO_ROOT_USERNAME" not in os.environ
    assert os.environ["ELEVADR_MONGO_APP_USERNAME"] == "elevadr_app"
    monkeypatch.delenv("ELEVADR_MONGO_APP_USERNAME")


# ---- provisioning -----------------------------------------------------------------------------

def test_user_is_created_with_exactly_readwrite_on_the_app_database() -> None:
    server = FakeServer()
    action = lr.provision_app_user(
        lr.build_mongodb_uri("elevadr_root", "RootPw123"), username="elevadr_app", password="AppPw456", database="elevadr", client_factory=server.factory
    )
    assert action == "created" and server.closed == 1
    user = server.users["elevadr_app"]
    assert user["roles"] == [{"role": "readWrite", "db": "elevadr"}]
    assert user["pwd"] == "AppPw456"
    assert "AppPw456" not in server.uris[0]  # the password travels in the command, not the URI


def test_existing_user_is_updated_not_duplicated() -> None:
    server = FakeServer()
    for _ in range(2):
        action = lr.provision_app_user(
            lr.build_mongodb_uri("elevadr_root", "RootPw123"), username="elevadr_app", password="pw", database="elevadr", client_factory=server.factory
        )
    assert action == "updated" and len(server.users) == 1


def test_verification_passes_for_a_least_privilege_user() -> None:
    facts = lr.verify_app_user("mongodb://app?authSource=elevadr", database="elevadr", client_factory=FakeServer().factory)
    assert len(facts) == 2


def test_verification_fails_if_the_user_is_too_powerful() -> None:
    with pytest.raises(lr.ProvisioningError, match="not least-privilege"):
        lr.verify_app_user("mongodb://app?authSource=elevadr", database="elevadr",
                           client_factory=FakeServer(app_can_read_admin=True).factory)


def test_verification_fails_if_the_user_lacks_needed_privileges() -> None:
    with pytest.raises(lr.ProvisioningError, match="cannot do what the backend needs"):
        lr.verify_app_user("mongodb://app?authSource=elevadr", database="elevadr",
                           client_factory=FakeServer(probe_fails=True).factory)


# ---- the one-time migration command ----------------------------------------------------------------

def test_migration_switches_the_uri_only_after_verification(tmp_path) -> None:
    path = _env(tmp_path)
    server, messages = FakeServer(), []
    assert lr.provision_command(path, client_factory=server.factory, out=messages.append) == 0
    values = lr.load_env(path)
    assert values["ELEVADR_MONGO_APP_USERNAME"] == "elevadr_app" and len(values["ELEVADR_MONGO_APP_PASSWORD"]) >= 40
    assert values["ELEVADR_MONGODB_URI"].startswith("mongodb://elevadr_app:") and "RootPw123" not in values["ELEVADR_MONGODB_URI"]
    assert values["ELEVADR_MONGO_ROOT_PASSWORD"] == "RootPw123"
    assert values["ELEVADR_AUTH_ENABLED"] == "true" and values["ELEVADR_JWT_SECRET"] == "j" * 64
    assert any("Restart eleVADR" in line for line in messages)


def test_migration_is_idempotent_and_keeps_the_same_app_password(tmp_path) -> None:
    path = _env(tmp_path)
    server = FakeServer()
    lr.provision_command(path, client_factory=server.factory, out=lambda _m: None)
    first = lr.load_env(path)
    assert lr.provision_command(path, client_factory=server.factory, out=lambda _m: None) == 0
    assert lr.load_env(path) == first


def test_failed_verification_leaves_the_environment_untouched(tmp_path) -> None:
    path = _env(tmp_path)
    before = path.read_bytes()
    messages: list[str] = []
    assert lr.provision_command(path, client_factory=FakeServer(app_can_read_admin=True).factory, out=messages.append) == 1
    assert path.read_bytes() == before
    assert any("NOT changed" in line for line in messages)


def test_unreachable_database_or_bad_root_credentials_leave_the_environment_untouched(tmp_path) -> None:
    path = _env(tmp_path)
    before = path.read_bytes()
    assert lr.provision_command(path, client_factory=FakeServer(root_ok=False).factory, out=lambda _m: None) == 1
    assert path.read_bytes() == before


def test_missing_pymongo_is_reported_distinctly(tmp_path) -> None:
    path = _env(tmp_path)
    before = path.read_bytes()

    def no_driver(*_a, **_k):
        raise ImportError("No module named pymongo")

    messages: list[str] = []
    assert lr.provision_command(path, client_factory=no_driver, out=messages.append) == 3
    assert path.read_bytes() == before and any("provision-app-user" in line for line in messages)


def test_missing_env_file_and_missing_root_credentials(tmp_path) -> None:
    assert lr.provision_command(tmp_path / "absent.env", out=lambda _m: None) == 2
    bare = tmp_path / "bare.env"
    bare.write_text("ELEVADR_AUTH_ENABLED=true\n", encoding="utf-8")
    assert lr.provision_command(bare, out=lambda _m: None) == 2


def test_revert_switches_back_to_the_root_uri(tmp_path) -> None:
    path = _env(tmp_path)
    lr.provision_command(path, client_factory=FakeServer().factory, out=lambda _m: None)
    assert lr.provision_command(path, revert=True, out=lambda _m: None) == 0
    assert lr.load_env(path)["ELEVADR_MONGODB_URI"] == lr.build_mongodb_uri("elevadr_root", "RootPw123")


# ---- wiring ---------------------------------------------------------------------------------------------

def test_setup_script_provisions_the_application_user_after_mongodb_is_healthy() -> None:
    script = (ROOT / "setup_elevadr_database.bat").read_text(encoding="utf-8")
    assert script.index("check_elevadr_database.bat") < script.index("backend.auth.local_runtime provision-app-user")


def test_compose_still_initializes_the_root_account_for_the_container_only() -> None:
    compose = (ROOT / "docker-compose.mongodb.yml").read_text(encoding="utf-8")
    assert "MONGODB_INITDB_ROOT_USERNAME" in compose
    assert "ELEVADR_MONGODB_URI" not in compose and "ELEVADR_MONGO_APP" not in compose
