"""A small bounded pool for analysis and context-discovery jobs.

Before this, every request started its own thread, so a handful of large uploads could exhaust CPU
and memory. Jobs now go through a fixed number of workers with a bounded queue of waiting jobs, and a
per-user cap so one account cannot occupy the whole pool. When there is no room the caller gets a
clear refusal (HTTP 429) instead of the machine slowing to a crawl.

Workers are daemon threads: stopping the server does not wait for a long-running job.

Settings (read once at startup):
    ELEVADR_JOB_WORKERS        jobs that run at the same time          default 2
    ELEVADR_JOB_QUEUE          jobs allowed to wait for a worker       default 8
    ELEVADR_MAX_JOBS_PER_USER  running + waiting jobs for one account  default 3 (0 = unlimited)
"""
from __future__ import annotations

import logging
import os
import queue
import threading
from collections.abc import Callable
from typing import Any

logger = logging.getLogger("elevadr.jobs")

DEFAULT_WORKERS = 2
DEFAULT_QUEUE = 8
DEFAULT_PER_USER = 3


class JobQueueFull(RuntimeError):
    """No room for another job right now. ``code`` is machine readable for the HTTP layer."""

    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def _env_int(name: str, default: int, *, minimum: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        return max(minimum, int(raw)) if raw else default
    except ValueError:
        return default


class JobPool:
    def __init__(self, workers: int = DEFAULT_WORKERS, queue_size: int = DEFAULT_QUEUE, per_user: int = DEFAULT_PER_USER) -> None:
        self.workers = max(1, workers)
        self.queue_size = max(0, queue_size)
        self.per_user = max(0, per_user)
        self._lock = threading.Lock()
        self._queue: queue.Queue[tuple[Callable[..., Any], tuple[Any, ...], Any]] = queue.Queue()
        self._active = 0  # running + waiting
        self._running = 0
        self._by_owner: dict[Any, int] = {}
        self._threads: list[threading.Thread] = []

    @classmethod
    def from_env(cls) -> JobPool:
        return cls(
            workers=_env_int("ELEVADR_JOB_WORKERS", DEFAULT_WORKERS, minimum=1),
            queue_size=_env_int("ELEVADR_JOB_QUEUE", DEFAULT_QUEUE, minimum=0),
            per_user=_env_int("ELEVADR_MAX_JOBS_PER_USER", DEFAULT_PER_USER, minimum=0),
        )

    @property
    def capacity(self) -> int:
        return self.workers + self.queue_size

    def _refusal(self, owner: Any) -> JobQueueFull | None:
        if self._active >= self.capacity:
            return JobQueueFull(
                f"eleVADR is busy: {self._active} analyses are running or waiting. Try again in a few minutes.",
                "server_busy",
            )
        if self.per_user and self._by_owner.get(owner, 0) >= self.per_user:
            return JobQueueFull(
                f"You already have {self._by_owner.get(owner, 0)} analyses in progress. "
                "Wait for one to finish, or cancel one, before starting another.",
                "too_many_jobs",
            )
        return None

    def unavailable(self, owner: Any = None) -> JobQueueFull | None:
        """The refusal ``submit`` would raise right now, or None. Lets callers refuse before reading an upload."""
        with self._lock:
            return self._refusal(owner)

    def reserve(self, owner: Any = None) -> None:
        """Atomically claim a slot before an upload is read.

        ``unavailable`` followed later by ``submit`` leaves a window in which many simultaneous uploads
        all pass the check. A reservation counts immediately; hand it to ``submit(reserved=True)`` or give
        it back with ``release``.
        """
        with self._lock:
            refusal = self._refusal(owner)
            if refusal is not None:
                raise refusal
            self._active += 1
            self._by_owner[owner] = self._by_owner.get(owner, 0) + 1

    def release(self, owner: Any = None) -> None:
        """Return a reservation that was never submitted."""
        with self._lock:
            self._active = max(0, self._active - 1)
            remaining = self._by_owner.get(owner, 1) - 1
            if remaining > 0:
                self._by_owner[owner] = remaining
            else:
                self._by_owner.pop(owner, None)

    def submit(self, fn: Callable[..., Any], args: tuple[Any, ...] = (), owner: Any = None, *, reserved: bool = False) -> None:
        with self._lock:
            if not reserved:
                refusal = self._refusal(owner)
                if refusal is not None:
                    raise refusal
                self._active += 1
                self._by_owner[owner] = self._by_owner.get(owner, 0) + 1
            self._start_workers()
        self._queue.put((fn, args, owner))

    def _start_workers(self) -> None:
        # Started on first use, so importing the server creates no threads. Caller holds the lock.
        while len(self._threads) < self.workers:
            thread = threading.Thread(target=self._work, name=f"elevadr-job-{len(self._threads) + 1}", daemon=True)
            self._threads.append(thread)
            thread.start()

    def _work(self) -> None:
        while True:
            fn, args, owner = self._queue.get()
            with self._lock:
                self._running += 1
            try:
                fn(*args)
            except Exception:  # job functions report their own failures; this only protects the worker
                logger.exception("Job function raised past its own error handling")
            finally:
                with self._lock:
                    self._running -= 1
                    self._active -= 1
                    remaining = self._by_owner.get(owner, 1) - 1
                    if remaining > 0:
                        self._by_owner[owner] = remaining
                    else:
                        self._by_owner.pop(owner, None)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "workers": self.workers,
                "running": self._running,
                "waiting": max(0, self._active - self._running),
                "queueSize": self.queue_size,
                "perUserLimit": self.per_user,
            }
