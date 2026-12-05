from __future__ import annotations

import tempfile
import threading
import time

import pytest

from backend.auth.models import AuthPrincipal
from backend.integration import http_reference_server as server
from backend.integration.job_pool import JobPool, JobQueueFull


def _wait_for(condition, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


class Gate:
    """A job body that blocks until released, recording when it starts and finishes."""

    def __init__(self) -> None:
        self.release = threading.Event()
        self.started: list[str] = []
        self.finished: list[str] = []
        self._lock = threading.Lock()

    def job(self, name: str) -> None:
        with self._lock:
            self.started.append(name)
        assert self.release.wait(10)
        with self._lock:
            self.finished.append(name)


# ---- pool behavior --------------------------------------------------------------------------------

def test_only_the_configured_number_of_jobs_run_at_once() -> None:
    pool, gate = JobPool(workers=2, queue_size=5, per_user=0), Gate()
    for index in range(5):
        pool.submit(gate.job, (f"j{index}",))
    assert _wait_for(lambda: len(gate.started) == 2)
    time.sleep(0.2)
    assert len(gate.started) == 2, "the other three must wait for a free worker"
    stats = pool.stats()
    assert stats["running"] == 2 and stats["waiting"] == 3
    gate.release.set()
    assert _wait_for(lambda: len(gate.finished) == 5)
    assert _wait_for(lambda: pool.stats() == {**pool.stats(), "running": 0, "waiting": 0})


def test_waiting_jobs_run_in_order() -> None:
    pool, gate = JobPool(workers=1, queue_size=5, per_user=0), Gate()
    for index in range(4):
        pool.submit(gate.job, (f"j{index}",))
    gate.release.set()
    assert _wait_for(lambda: len(gate.finished) == 4)
    assert gate.finished == ["j0", "j1", "j2", "j3"]


def test_a_full_pool_refuses_and_recovers() -> None:
    pool, gate = JobPool(workers=1, queue_size=1, per_user=0), Gate()
    pool.submit(gate.job, ("running",))
    pool.submit(gate.job, ("waiting",))
    with pytest.raises(JobQueueFull) as refused:
        pool.submit(gate.job, ("rejected",))
    assert refused.value.code == "server_busy" and "busy" in str(refused.value)
    assert pool.unavailable() is not None
    gate.release.set()
    assert _wait_for(lambda: pool.unavailable() is None)
    pool.submit(lambda: None)


def test_one_account_cannot_occupy_the_whole_pool() -> None:
    pool, gate = JobPool(workers=2, queue_size=6, per_user=2), Gate()
    pool.submit(gate.job, ("a1",), owner="alice")
    pool.submit(gate.job, ("a2",), owner="alice")
    with pytest.raises(JobQueueFull) as refused:
        pool.submit(gate.job, ("a3",), owner="alice")
    assert refused.value.code == "too_many_jobs" and "already have 2" in str(refused.value)
    pool.submit(gate.job, ("b1",), owner="bob")  # other accounts are unaffected
    assert pool.unavailable("alice") is not None and pool.unavailable("bob") is None
    gate.release.set()
    assert _wait_for(lambda: pool.unavailable("alice") is None)


def test_per_user_limit_zero_means_unlimited() -> None:
    pool, gate = JobPool(workers=1, queue_size=9, per_user=0), Gate()
    for index in range(6):
        pool.submit(gate.job, (f"j{index}",), owner="alice")
    gate.release.set()
    assert _wait_for(lambda: len(gate.finished) == 6)


def test_a_job_that_raises_does_not_kill_its_worker_or_leak_a_slot() -> None:
    pool = JobPool(workers=1, queue_size=1, per_user=1)
    done = threading.Event()

    def explode() -> None:
        raise RuntimeError("boom")

    pool.submit(explode, owner="alice")
    assert _wait_for(lambda: pool.unavailable("alice") is None), "the slot must be released after a failure"
    pool.submit(done.set, owner="alice")
    assert done.wait(5), "the same worker must keep serving jobs"


def test_workers_are_daemon_threads_so_stopping_the_server_is_not_blocked() -> None:
    pool, gate = JobPool(workers=2, queue_size=0, per_user=0), Gate()
    pool.submit(gate.job, ("x",))
    assert _wait_for(lambda: gate.started)
    workers = [t for t in threading.enumerate() if t.name.startswith("elevadr-job-")]
    assert workers and all(t.daemon for t in workers)
    gate.release.set()


def test_importing_the_pool_starts_no_threads() -> None:
    before = {t.name for t in threading.enumerate()}
    JobPool(workers=3, queue_size=3, per_user=1)
    assert {t.name for t in threading.enumerate()} == before


def test_settings_come_from_the_environment_with_safe_fallbacks(monkeypatch) -> None:
    for name in ("ELEVADR_JOB_WORKERS", "ELEVADR_JOB_QUEUE", "ELEVADR_MAX_JOBS_PER_USER"):
        monkeypatch.delenv(name, raising=False)
    pool = JobPool.from_env()
    assert (pool.workers, pool.queue_size, pool.per_user) == (2, 8, 3)
    monkeypatch.setenv("ELEVADR_JOB_WORKERS", "4")
    monkeypatch.setenv("ELEVADR_JOB_QUEUE", "0")
    monkeypatch.setenv("ELEVADR_MAX_JOBS_PER_USER", "0")
    pool = JobPool.from_env()
    assert (pool.workers, pool.queue_size, pool.per_user, pool.capacity) == (4, 0, 0, 4)
    monkeypatch.setenv("ELEVADR_JOB_WORKERS", "0")       # at least one worker
    monkeypatch.setenv("ELEVADR_JOB_QUEUE", "plenty")    # unparseable: default
    assert (JobPool.from_env().workers, JobPool.from_env().queue_size) == (1, 8)


# ---- through the request handler -------------------------------------------------------------------

ALICE = AuthPrincipal("alice-id", "alice", True, "analyst")


def _handler(path, principal=ALICE):
    handler = object.__new__(server.Handler)
    handler.path = path
    handler.headers = {}
    handler._require_authenticated_request = lambda: True
    handler._require_write_access = lambda: True
    handler._current_principal = lambda: principal
    def upload():
        path = handler._job_dir / "upload.pcap"  # the handler streams uploads into its private directory
        path.write_bytes(b"PCAP")
        return path

    handler._multipart_file = lambda: (upload(), "a.pcap")
    handler._multipart = lambda: (upload(), "a.pcap", {"schemaVersion": 3}, None, None, None)
    responses: list[tuple[int, dict, dict | None]] = []
    handler._json = lambda status, payload, extra_headers=None: responses.append((status, payload, extra_headers))
    return handler, responses


class ExplodingPool:
    """Accepts the reservation, then fails to take the job (anything unexpected after the slot is claimed)."""

    def __init__(self):
        self.reserved = 0
        self.released = 0

    def reserve(self, owner=None):
        self.reserved += 1

    def release(self, owner=None):
        self.released += 1

    def submit(self, fn, args=(), owner=None, reserved=False):
        raise KeyError("pool exploded")

    def stats(self):
        return {}


class BusyPool(ExplodingPool):
    def reserve(self, owner=None):
        raise JobQueueFull("You already have 3 analyses in progress. Wait for one to finish, or cancel one, before starting another.", "too_many_jobs")


@pytest.fixture
def clean_registries(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(server, "_CAPTURE_STORE", None)
    monkeypatch.setattr(server, "_REPORT_STORE", None)
    before = (dict(server._DISCOVERY_JOBS), dict(server._ANALYSIS_JOBS))
    yield tmp_path
    server._DISCOVERY_JOBS.clear()
    server._DISCOVERY_JOBS.update(before[0])
    server._ANALYSIS_JOBS.clear()
    server._ANALYSIS_JOBS.update(before[1])


@pytest.mark.parametrize("path", [server.DISCOVERY_PATH, server.PCAP_PATH])
def test_a_busy_server_answers_429_before_reading_the_upload(monkeypatch, clean_registries, path) -> None:
    monkeypatch.setattr(server, "_JOB_POOL", BusyPool())
    handler, responses = _handler(path)
    handler._multipart = handler._multipart_file = lambda: (_ for _ in ()).throw(AssertionError("must not read the upload"))
    handler._busy = lambda refusal: handler._json(429, {"error": refusal.code, "message": str(refusal), "retryAfterSeconds": 15}, {"Retry-After": "15"})
    handler.do_POST()
    status, payload, headers = responses[-1]
    assert status == 429 and payload["error"] == "too_many_jobs" and payload["retryAfterSeconds"] == 15
    assert headers == {"Retry-After": "15"} and "already have 3" in payload["message"]


@pytest.mark.parametrize("path,registry,lock", [
    (server.DISCOVERY_PATH, "_DISCOVERY_JOBS", "_DISCOVERY_LOCK"),
    (server.PCAP_PATH, "_ANALYSIS_JOBS", "_ANALYSIS_LOCK"),
])
def test_a_job_the_pool_fails_to_take_leaves_nothing_behind(monkeypatch, clean_registries, path, registry, lock) -> None:
    pool = ExplodingPool()
    monkeypatch.setattr(server, "_JOB_POOL", pool)
    jobs_before = dict(getattr(server, registry))
    handler, responses = _handler(path)
    handler.do_POST()
    status, payload, _headers = responses[-1]
    assert status == 500 and "exploded" not in str(payload), "internals must not reach the client"
    assert getattr(server, registry) == jobs_before, "the failed job must not stay in the registry"
    assert list(clean_registries.iterdir()) == [], "the temporary upload directory must be deleted"
    assert (pool.reserved, pool.released) == (1, 1), "the reserved slot must be given back"


def test_an_accepted_job_runs_and_is_reported_as_queued(monkeypatch, clean_registries) -> None:
    ran: list[tuple] = []
    monkeypatch.setattr(server, "_JOB_POOL", JobPool(workers=1, queue_size=1, per_user=0))
    monkeypatch.setattr(server, "_run_discovery_job", lambda *args: ran.append(args))
    handler, responses = _handler(server.DISCOVERY_PATH)
    handler.do_POST()
    status, payload, _headers = responses[-1]
    assert status == 202 and payload["status"] == "queued"
    assert _wait_for(lambda: len(ran) == 1)
    assert ran[0][0] == payload["jobId"] and ran[0][3] == "alice-id"


def test_the_pool_state_is_visible_to_signed_in_users_in_the_health_report(monkeypatch) -> None:
    monkeypatch.setattr(server, "_JOB_POOL", JobPool(workers=3, queue_size=5, per_user=2))
    from unittest.mock import patch

    with patch("backend.runtime.zeek_runtime.describe_zeek_runtime", return_value="test"):
        payload = server.health_payload()
    assert payload["jobs"] == {"workers": 3, "running": 0, "waiting": 0, "queueSize": 5, "perUserLimit": 2}
    assert "jobs" not in server.public_health_payload()


# ---- refusing an upload politely ---------------------------------------------------------------------------------

class _CountingBody:
    def __init__(self, size: int) -> None:
        self.remaining, self.reads = size, 0

    def read(self, count: int = -1) -> bytes:
        self.reads += 1
        chunk = min(self.remaining, count if count > 0 else self.remaining)
        self.remaining -= chunk
        return b"\x00" * chunk


def test_a_refused_upload_is_drained_after_the_answer_so_the_client_can_read_it(monkeypatch, clean_registries) -> None:
    monkeypatch.setattr(server, "_JOB_POOL", BusyPool())
    handler, responses = _handler(server.PCAP_PATH)
    body = _CountingBody(3 * 1024 * 1024 + 5)
    handler.headers = {"Content-Length": str(body.remaining)}
    handler.rfile = body
    handler.do_POST()
    assert responses[-1][0] == 429
    assert body.remaining == 0, "the rest of the upload must be read and thrown away"
    assert body.reads == 4, "in 1 MiB steps, never all at once"


def test_draining_is_bounded_and_tolerates_bad_headers_and_dead_sockets(monkeypatch) -> None:
    monkeypatch.setattr(server, "MAX_PCAP_UPLOAD_BYTES", 2 * 1024 * 1024)
    handler, _ = _handler(server.PCAP_PATH)
    handler.headers = {"Content-Length": str(10 * 1024 * 1024 * 1024)}
    handler.rfile = body = _CountingBody(10 * 1024 * 1024 * 1024)
    handler._discard_request_body()
    assert 10 * 1024 * 1024 * 1024 - body.remaining == 2 * 1024 * 1024, "never reads beyond the upload limit"

    for bad in ({"Content-Length": "abc"}, {"Content-Length": ""}, {}):
        handler.headers = bad
        handler._discard_request_body()  # must not raise

    class Dead:
        def read(self, _count=-1):
            raise TimeoutError("client stopped sending")

    handler.headers = {"Content-Length": "100"}
    handler.rfile = Dead()
    handler._discard_request_body()  # must not raise


# ---- reservations ------------------------------------------------------------------------------------------------

def test_reservations_count_at_once_so_simultaneous_uploads_cannot_all_pass() -> None:
    pool = JobPool(workers=1, queue_size=1, per_user=0)
    pool.reserve("a")
    pool.reserve("b")
    with pytest.raises(JobQueueFull) as refusal:
        pool.reserve("c")
    assert refusal.value.code == "server_busy"
    pool.release("a")
    pool.reserve("c")  # the released slot is reusable


def test_a_reserved_submit_does_not_count_twice() -> None:
    pool = JobPool(workers=1, queue_size=0, per_user=1)
    done = threading.Event()
    pool.reserve("a")
    pool.submit(done.set, owner="a", reserved=True)
    assert done.wait(5)
    assert _wait_for(lambda: pool.stats()["running"] == 0 and pool.unavailable("a") is None)


def test_per_user_limit_applies_to_reservations() -> None:
    pool = JobPool(workers=4, queue_size=4, per_user=1)
    pool.reserve("a")
    with pytest.raises(JobQueueFull) as refusal:
        pool.reserve("a")
    assert refusal.value.code == "too_many_jobs"
