from __future__ import annotations

import logging
import sys

import pytest

from backend.integration import http_reference_server as server


@pytest.fixture(autouse=True)
def _clean_login_state():
    server._LOGIN_FAILURES.clear()
    yield
    server._LOGIN_FAILURES.clear()


def _fail(ip: str, user: str, times: int) -> None:
    for _ in range(times):
        server._record_login_failure(ip, user)


# ---- login throttle -------------------------------------------------------

def test_lockout_starts_at_max_failures_and_reports_wait() -> None:
    _fail("10.0.0.1", "alice", server.LOGIN_MAX_FAILURES - 1)
    assert server._login_retry_after("10.0.0.1", "alice") == 0
    _fail("10.0.0.1", "alice", 1)
    wait = server._login_retry_after("10.0.0.1", "alice")
    assert 1 <= wait <= server.LOGIN_WINDOW_SECONDS


def test_success_clears_throttle_and_username_is_case_insensitive() -> None:
    _fail("10.0.0.1", "Alice", server.LOGIN_MAX_FAILURES)
    assert server._login_retry_after("10.0.0.1", "alice") > 0
    server._clear_login_failures("10.0.0.1", " ALICE ")
    assert server._login_retry_after("10.0.0.1", "alice") == 0


def test_failures_expire_after_window(monkeypatch) -> None:
    now = [1_000_000.0]
    monkeypatch.setattr(server.time, "time", lambda: now[0])
    _fail("10.0.0.1", "alice", server.LOGIN_MAX_FAILURES)
    assert server._login_retry_after("10.0.0.1", "alice") > 0
    now[0] += server.LOGIN_WINDOW_SECONDS + 1
    assert server._login_retry_after("10.0.0.1", "alice") == 0


def test_expired_entries_are_not_retained_after_a_check(monkeypatch) -> None:
    now = [1_000_000.0]
    monkeypatch.setattr(server.time, "time", lambda: now[0])
    _fail("10.0.0.1", "alice", 2)
    now[0] += server.LOGIN_WINDOW_SECONDS + 1
    server._login_retry_after("10.0.0.1", "alice")
    assert server._LOGIN_FAILURES == {}


def test_username_spray_cannot_grow_the_table_without_bound(monkeypatch) -> None:
    monkeypatch.setattr(server, "LOGIN_MAX_TRACKED_KEYS", 50)
    for index in range(500):
        server._record_login_failure("10.9.9.9", f"user-{index}")
    assert len(server._LOGIN_FAILURES) <= 50
    # The attacking address itself stays throttled because its key is the newest.
    assert server._login_retry_after("10.9.9.9", "someone-else") > 0


def test_eviction_follows_recency_even_when_every_timestamp_ties(monkeypatch) -> None:
    """Coarse clocks (Windows ticks about every 15 ms) give many failures the same timestamp.

    The cap must then evict the least recently used keys, never the attacker's own address,
    or a username spray from one address would escape the per-address throttle.
    """
    monkeypatch.setattr(server.time, "time", lambda: 1_000_000.0)
    monkeypatch.setattr(server, "LOGIN_MAX_TRACKED_KEYS", 50)
    for index in range(500):
        server._record_login_failure("10.9.9.9", f"user-{index}")
    assert len(server._LOGIN_FAILURES) <= 50
    assert "ip:10.9.9.9" in server._LOGIN_FAILURES
    assert server._login_retry_after("10.9.9.9", "someone-else") > 0


def test_a_stale_bystander_is_evicted_before_an_active_attacker(monkeypatch) -> None:
    monkeypatch.setattr(server, "LOGIN_MAX_TRACKED_KEYS", 6)
    server._record_login_failure("10.0.0.1", "bystander")          # inserted first, never touched again
    for index in range(40):
        server._record_login_failure("10.9.9.9", f"user-{index}")
    assert "ip:10.9.9.9" in server._LOGIN_FAILURES and "user:bystander" not in server._LOGIN_FAILURES


def test_one_address_cannot_lock_someone_elses_account() -> None:
    """A single caller is stopped by the per-address limit long before the account limit is reached."""
    _fail("10.0.0.1", "alice", server.LOGIN_MAX_FAILURES)
    assert server._login_retry_after("10.0.0.1", "alice") > 0           # the attacker is throttled
    assert server._login_retry_after("10.0.0.2", "bob") == 0
    assert server._login_retry_after("10.0.0.2", "alice") == 0          # alice can still sign in elsewhere


def test_an_account_locks_only_after_many_failures_from_many_addresses() -> None:
    for index in range(server.LOGIN_MAX_USER_FAILURES - 1):
        server._record_login_failure(f"10.1.{index // 200}.{index % 200}", "alice")
    assert server._login_retry_after("10.9.9.9", "alice") == 0
    server._record_login_failure("10.8.8.8", "alice")
    assert server._login_retry_after("10.9.9.9", "alice") > 0


def test_password_change_guessing_is_throttled_per_account() -> None:
    keys = ("pw:user-1",)
    for _ in range(server.LOGIN_MAX_FAILURES):
        server._record_failure_keys(keys)
    assert server._retry_after_keys(keys) > 0
    assert server._retry_after_keys(("pw:user-2",)) == 0
    server._clear_failure_keys(keys)
    assert server._retry_after_keys(keys) == 0


# ---- startup guards -------------------------------------------------------

@pytest.mark.parametrize("host", ["127.0.0.1", "127.9.9.9", "::1", "[::1]", "localhost", "LOCALHOST"])
def test_loopback_hosts_are_accepted(host) -> None:
    assert server._is_loopback_host(host) is True


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "10.0.0.7", "example.com", ""])
def test_non_loopback_hosts_are_rejected(host) -> None:
    assert server._is_loopback_host(host) is False


def test_main_refuses_non_loopback_bind_without_flag(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "argv", ["server", "--host", "0.0.0.0"])
    monkeypatch.setattr(server, "_python_version_error", lambda *_a: None)
    assert server.main() == 2
    assert "refusing to bind" in capsys.readouterr().out


def test_python_version_gate() -> None:
    assert server._python_version_error((3, 11, 9)) is not None
    assert "3.12" in server._python_version_error((3, 11, 9))
    assert server._python_version_error((3, 12, 0)) is None
    assert server._python_version_error((3, 13, 1)) is None


# ---- audit failures are logged, not silent --------------------------------

def test_audit_failure_is_logged_and_does_not_raise(monkeypatch) -> None:
    class Boom:
        def record(self, **_kwargs):
            raise RuntimeError("mongo down")

    records: list[logging.LogRecord] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record)

    handler = Capture(level=logging.WARNING)
    logger = logging.getLogger("elevadr.server")
    logger.addHandler(handler)
    try:
        monkeypatch.setattr(server, "_AUDIT_STORE", Boom())
        server._audit("auth.login", "failure")
    finally:
        logger.removeHandler(handler)
    assert any("could not be written" in r.getMessage() for r in records)
