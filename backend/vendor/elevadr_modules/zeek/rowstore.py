"""A list-like store for parsed Zeek rows that keeps big logs on disk instead of in memory.

A parsed Zeek row is a Python dict, and a dict costs roughly 3 KB however short the log line was, so a capture with
millions of connections needs tens of gigabytes if every row stays in memory. ``RowStore`` keeps the rows of one log
in memory while the log is small. Once it passes ``resident_rows`` it writes the rows to a private temporary file in
chunks and keeps only the newest chunk in memory. Reading it back hands out fresh dicts one chunk at a time, so a
detector that loops over ``context.connections`` sees exactly what it saw with a plain list, at a bounded memory cost.

The rows given to a store must stay unchanged after they are added; a change made to a row that has already been
written to disk is not kept. ``marshal`` is used for the chunks because it is fast and it only ever reads files this
process wrote itself, into a directory only this user can open.
"""
from __future__ import annotations

import marshal
import os
import shutil
import tempfile
import threading
import time
import weakref
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

DEFAULT_RESIDENT_ROWS = 50_000
DEFAULT_CHUNK_ROWS = 20_000


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


def resident_rows_limit() -> int:
    """Rows of one log kept in memory before it moves to disk (``ELEVADR_ZEEK_RESIDENT_ROWS``)."""
    return _env_int("ELEVADR_ZEEK_RESIDENT_ROWS", DEFAULT_RESIDENT_ROWS)


def _remove_tree(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)


def _owned_by_me(info: os.stat_result) -> bool:
    """True when this user owns the folder. Windows has no user ids in stat; its temp folder is already per-user."""
    getuid = getattr(os, "getuid", None)
    return True if getuid is None else info.st_uid == getuid()


SPOOL_PREFIX = "elevadr-rows-"
STALE_AFTER_SECONDS = 24 * 3600
_swept = False


def sweep_stale_spools(now: float | None = None, directory: str | None = None) -> int:
    """Remove spool folders left behind by a process that was killed, once per process.

    Only folders with this module's prefix, owned by this user and untouched for a day are removed."""
    global _swept
    if directory is None:
        if _swept:
            return 0
        _swept = True
    root = Path(directory or tempfile.gettempdir())
    cutoff = (now if now is not None else time.time()) - STALE_AFTER_SECONDS
    removed = 0
    try:
        candidates = list(root.glob(SPOOL_PREFIX + "*"))
    except OSError:
        return 0
    for path in candidates:
        try:
            info = path.lstat()
            if path.is_dir() and not path.is_symlink() and info.st_mtime < cutoff and _owned_by_me(info):
                shutil.rmtree(path, ignore_errors=True)
                removed += 1
        except OSError:
            continue
    return removed


class RowStore(Sequence):
    """Rows of one Zeek log: a plain list while small, chunks in a temporary file once large."""

    def __init__(self, rows: Iterable[dict[str, Any]] = (), *, resident_rows: int | None = None, chunk_rows: int | None = None) -> None:
        self._resident_limit = max(1, resident_rows if resident_rows is not None else resident_rows_limit())
        # A chunk is never larger than the resident limit, so a low limit really does keep memory low.
        self._chunk_rows = max(1, min(chunk_rows if chunk_rows is not None else DEFAULT_CHUNK_ROWS, self._resident_limit))
        self._buffer: list[dict[str, Any]] = []
        self._chunks: list[tuple[int, int, int]] = []  # (offset, byte length, row count) in the spool file
        self._flushed_rows = 0
        self._dir: str | None = None
        self._path: str | None = None
        self._cleanup: weakref.finalize | None = None
        self._lock = threading.Lock()
        self._cache: tuple[int, list[dict[str, Any]]] | None = None  # the last chunk decoded for __getitem__
        for row in rows:
            self.append(row)

    # -- building ------------------------------------------------------------------------------------------------
    def append(self, row: dict[str, Any]) -> None:
        self._buffer.append(row)
        if self._chunks or len(self._buffer) > self._resident_limit:
            if len(self._buffer) >= self._chunk_rows:
                self._flush()

    def _flush(self) -> None:
        if not self._buffer:
            return
        if self._path is None:
            sweep_stale_spools()
            self._dir = tempfile.mkdtemp(prefix=SPOOL_PREFIX)
            self._path = os.path.join(self._dir, "rows.bin")
            self._cleanup = weakref.finalize(self, _remove_tree, self._dir)
        with open(self._path, "ab") as handle:
            for start in range(0, len(self._buffer), self._chunk_rows):
                piece = self._buffer[start : start + self._chunk_rows]
                payload = marshal.dumps(piece)
                offset = handle.tell()
                handle.write(payload)
                self._chunks.append((offset, len(payload), len(piece)))
                self._flushed_rows += len(piece)
        self._buffer = []

    def seal(self) -> RowStore:
        """Call once all rows are added. Whatever is still buffered stays in memory (at most one chunk)."""
        return self

    # -- reading -------------------------------------------------------------------------------------------------
    def __len__(self) -> int:
        return self._flushed_rows + len(self._buffer)

    def __bool__(self) -> bool:
        return len(self) > 0

    def _read_chunk(self, index: int) -> list[dict[str, Any]]:
        offset, length, _rows = self._chunks[index]
        assert self._path is not None
        with open(self._path, "rb") as handle:
            handle.seek(offset)
            data = handle.read(length)
        if len(data) != length:
            raise OSError("The temporary row file is shorter than expected")
        return marshal.loads(data)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for index in range(len(self._chunks)):
            yield from self._read_chunk(index)
        yield from list(self._buffer)

    def __getitem__(self, item: int | slice) -> Any:
        if isinstance(item, slice):
            return [self[i] for i in range(*item.indices(len(self)))]
        position = item + len(self) if item < 0 else item
        if not 0 <= position < len(self):
            raise IndexError("row index out of range")
        if position >= self._flushed_rows:
            return self._buffer[position - self._flushed_rows]
        start = 0
        for index, (_offset, _length, rows) in enumerate(self._chunks):
            if position < start + rows:
                with self._lock:
                    if self._cache is None or self._cache[0] != index:
                        self._cache = (index, self._read_chunk(index))
                    return self._cache[1][position - start]
            start += rows
        raise IndexError("row index out of range")  # pragma: no cover

    def __eq__(self, other: object) -> bool:
        if isinstance(other, RowStore | list | tuple):
            return len(self) == len(other) and all(a == b for a, b in zip(self, other, strict=True))
        return NotImplemented

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return f"RowStore(rows={len(self)}, on_disk={self._flushed_rows})"

    @property
    def on_disk_rows(self) -> int:
        return self._flushed_rows

    def spool_path(self) -> Path | None:
        return Path(self._path) if self._path else None

    def close(self) -> None:
        """Remove the temporary file now (it is also removed when the store is garbage collected or the process ends)."""
        if self._cleanup is not None:
            self._cleanup()
        self._chunks = []
        self._flushed_rows = 0
        self._buffer = []
        self._cache = None
