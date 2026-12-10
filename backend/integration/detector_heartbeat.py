"""Shows that a long-running detector is still working.

Detector modules run inside the analysis thread and report nothing while they work, so a module that takes minutes on a
large capture looks frozen: the progress line only changes between modules. This starts one background thread for the
whole detector stage. While a module is running it reports, every few seconds, which module it is, how long it has been
on it, and how many connections the capture holds.

The progress callback also carries cancellation: it raises when the user cancels. A raise on this thread cannot stop the
detector (the analysis thread notices at the next module boundary, as it always did), so it only silences the
heartbeat, and the callback checks for cancellation before it updates anything, so a "canceling" state is never
overwritten.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

Emit = Callable[[str, int | None, str, str | None], None]
SLOW_MODULE_SECONDS = 30.0

logger = logging.getLogger("elevadr.analysis")


def format_elapsed(seconds: float) -> str:
    whole = int(seconds)
    return f"{whole}s" if whole < 60 else f"{whole // 60}m {whole % 60:02d}s"


@dataclass(slots=True)
class _Current:
    index: int
    total: int
    module_id: str
    value: int | None
    connections: int
    started: float


class DetectorHeartbeat:
    def __init__(self, emit: Emit, *, interval: float = 3.0, clock: Callable[[], float] = time.monotonic) -> None:
        self._emit = emit
        self._interval = interval
        self._clock = clock
        self._lock = threading.Lock()
        self._current: _Current | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._silenced = False

    def __enter__(self) -> "DetectorHeartbeat":
        self._thread = threading.Thread(target=self._run, name="detector-heartbeat", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)

    def begin(self, index: int, total: int, module_id: str, value: int | None, connections: int) -> None:
        with self._lock:
            self._current = _Current(index, total, module_id, value, connections, self._clock())

    def end(self) -> float:
        """Stop reporting for the current module and return how long it ran, logging it if it was slow."""
        with self._lock:
            current, self._current = self._current, None
        if current is None:
            return 0.0
        elapsed = self._clock() - current.started
        if elapsed >= SLOW_MODULE_SECONDS:
            logger.warning(
                "Detector module %s took %s on %s connection(s)", current.module_id, format_elapsed(elapsed), f"{current.connections:,}"
            )
        return elapsed

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            if self._silenced:
                return
            with self._lock:
                current = self._current
            if current is None:
                continue
            elapsed = self._clock() - current.started
            if elapsed < self._interval:
                continue
            detail = f"{current.module_id} · {format_elapsed(elapsed)} on this module"
            if current.connections:
                detail += f" · {current.connections:,} connections in the capture"
            try:
                self._emit("detectors", current.value, f"Running detector modules {current.index}/{current.total}…", detail)
            except BaseException:  # includes the cancellation signal; see the module docstring
                self._silenced = True
                return
