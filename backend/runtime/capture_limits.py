"""Limits and plain-language failures for large packet captures.

Three things live here so they can be tested without running Zeek:

* limits that grow with the capture (the time limit and the log-size cap), unless the administrator set them;
* a free-disk check before a big job starts, instead of a failure hours in;
* turning Zeek's bare exit codes into advice (a Docker out-of-memory kill is exit code 137 with no other output).

Messages are one line and name settings, not folders: they are shown to analysts, and on a shared server a folder
path is not theirs to see.
"""
from __future__ import annotations

import os
import shutil
from collections.abc import Iterable
from pathlib import Path

GIB = 1024**3
MIB = 1024**2
BASE_TIMEOUT_SECONDS = 3600.0
TIMEOUT_SECONDS_PER_GIB = 900.0  # a quarter of an hour per gigabyte of capture, far slower than Zeek really runs
BASE_LOG_CAP_BYTES = 2048 * MIB
DISK_MARGIN_BYTES = 256 * MIB
DISK_MARGIN_FRACTION = 0.10
# The row files written while detectors run were measured at about twice the size of the Zeek logs they come from.
ROW_FILE_FACTOR = 2.0


class InsufficientDiskSpace(RuntimeError):
    """Not enough free disk space for the job, found before it started."""


def scaled_timeout_seconds(capture_bytes: int | None) -> float:
    """One hour, or a quarter of an hour per gigabyte of capture when that is longer."""
    if not capture_bytes or capture_bytes <= 0:
        return BASE_TIMEOUT_SECONDS
    return max(BASE_TIMEOUT_SECONDS, TIMEOUT_SECONDS_PER_GIB * capture_bytes / GIB)


def scaled_log_cap_bytes(capture_bytes: int | None) -> int:
    """2 GiB of Zeek logs, or the size of the capture when that is larger.

    The cap protects the disk from a crafted capture that makes Zeek write far more than it read; the logs are read as
    a stream, so it no longer protects memory."""
    if not capture_bytes or capture_bytes <= 0:
        return BASE_LOG_CAP_BYTES
    return max(BASE_LOG_CAP_BYTES, int(capture_bytes))


def _human(size: float) -> str:
    return f"{size / GIB:.1f} GB" if size >= GIB else f"{size / MIB:.0f} MB"


def _existing_ancestor(path: Path) -> Path:
    current = path
    while not current.exists() and current.parent != current:
        current = current.parent
    return current


def estimate_logs_bytes(capture_bytes: int, log_cap_bytes: int | None) -> int:
    """A generous estimate of the Zeek logs for a capture: its own size, never more than the log cap."""
    estimate = max(int(capture_bytes), 0)
    return min(estimate, log_cap_bytes) if log_cap_bytes else estimate


def check_free_space(needs: Iterable[tuple[str, Path, int]], *, disabled: bool | None = None) -> None:
    """Raise ``InsufficientDiskSpace`` when a drive cannot hold what the job will write to it.

    ``needs`` is ``(what it is for, folder, bytes)``. Needs on the same drive are added together, because the
    drive has to hold all of them at once. ``ELEVADR_DISK_CHECK=off`` skips the check."""
    if disabled is None:
        disabled = os.environ.get("ELEVADR_DISK_CHECK", "").strip().lower() in {"off", "0", "false", "no"}
    if disabled:
        return
    per_drive: dict[int, dict[str, object]] = {}
    for label, folder, size in needs:
        if size <= 0:
            continue
        anchor = _existing_ancestor(Path(folder))
        try:
            device = anchor.stat().st_dev
            free = shutil.disk_usage(anchor).free
        except OSError:
            continue  # cannot tell, so do not block the job on a guess
        entry = per_drive.setdefault(device, {"free": free, "labels": [], "bytes": 0})
        entry["labels"].append(label)  # type: ignore[union-attr]
        entry["bytes"] = int(entry["bytes"]) + int(size)  # type: ignore[call-overload]
    for entry in per_drive.values():
        required = int(entry["bytes"]) * (1 + DISK_MARGIN_FRACTION) + DISK_MARGIN_BYTES  # type: ignore[call-overload]
        free = int(entry["free"])  # type: ignore[call-overload]
        if free < required:
            labels = " and ".join(dict.fromkeys(entry["labels"]))  # type: ignore[arg-type]
            raise InsufficientDiskSpace(
                f"Not enough free disk space for {labels}: about {_human(required)} is needed and {_human(free)} is free. "
                "Free some space, or point TMPDIR (temporary files) or ELEVADR_STORAGE_ROOT (retained captures) at a larger drive."
            )


def explain_zeek_exit(returncode: int, output: str, *, docker: bool, memory_setting: str | None = None) -> str:
    """Advice for a Zeek run that ended with an error, or an empty string when there is nothing better than its own output."""
    text = (output or "").lower()
    if "no space left on device" in text or "disk quota exceeded" in text:
        return (
            "Zeek ran out of disk space while writing its logs. Free some disk space, or move the temporary folder (TMPDIR) "
            "to a larger drive, then try again."
        )
    # 137 is "killed" (128 + SIGKILL) as a container reports it; a native process killed by the system reports -9.
    if returncode in (137, -9):
        limit = f" (the container is limited to {memory_setting})" if docker and memory_setting else ""
        advice = (
            "Raise ELEVADR_ZEEK_MEMORY (for example 8g)"
            + (", and make sure Docker Desktop is allowed that much memory under Settings, Resources" if docker else "")
            + "."
        )
        return (
            f"Zeek was stopped by the system (exit code {returncode}), which almost always means it ran out of memory{limit}. {advice} "
            "A capture with a very large number of simultaneous connections, such as a port scan, needs the most."
        )
    if returncode in (139, -11):
        return (
            f"Zeek crashed (exit code {returncode}) while reading this capture. The capture may be damaged. "
            "Try opening it in Wireshark, or retry; if it keeps happening, report it with the capture's size and source."
        )
    if docker and returncode == 125:
        return "Docker could not start the Zeek container. Check that Docker Desktop is running and has enough memory and disk space available."
    return ""
