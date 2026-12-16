"""Browse folders and pick a packet capture on the computer that runs the eleVADR backend.

A browser cannot hand a program the full path of a file it picked, and uploading a capture of several gigabytes to a
program on the same computer is slow and doubles the disk space. When the backend runs on the analyst's own computer
it can read the capture where it is. This module lists folders and checks a chosen file; it only ever reads
a directory's names and the first few bytes of a capture, and it changes nothing.

It is meant for a backend that listens on this computer only (see ``ELEVADR_LOCAL_FILES``), where any folder may be
browsed. A shared server must not let its users browse the server's whole disk: there an administrator lists the
folders that may be opened (``ELEVADR_LOCAL_FILES_FOLDERS``, for example a drop folder that captures are copied into),
and nothing outside them can be listed or opened, including through symbolic links.
"""
from __future__ import annotations

import os
import stat
import string
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CAPTURE_SUFFIXES = (".pcap", ".pcapng")
REPORT_SUFFIXES = (".json",)
# A saved report is read whole by the browser, so there is a limit well above the largest reports made so far (about 100 MB).
MAX_REPORT_BYTES = 256 * 1024 * 1024
MAX_LISTED_ENTRIES = 5000
MAX_PATH_CHARS = 1024
# Classic pcap (both byte orders, microsecond and nanosecond) and pcapng's section header block.
_PCAP_MAGICS = frozenset({
    bytes.fromhex("a1b2c3d4"), bytes.fromhex("d4c3b2a1"), bytes.fromhex("a1b23c4d"), bytes.fromhex("4d3cb2a1"),
})
_PCAPNG_MAGIC = bytes.fromhex("0a0d0d0a")
_FILE_ATTRIBUTE_HIDDEN = 0x2
_FILE_ATTRIBUTE_SYSTEM = 0x4


class LocalFileError(ValueError):
    """A problem with a chosen path, with a short code the interface can act on and a message safe to show."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def local_files_enabled(setting: str | None, bound_to_loopback: bool, folders: tuple[Path, ...] = ()) -> bool:
    """``ELEVADR_LOCAL_FILES``: ``on`` / ``off`` / ``auto``.

    ``auto`` (the default) turns the feature on when the backend listens on this computer only, or when an administrator
    has listed the folders that may be opened. ``off`` always wins."""
    value = (setting or "auto").strip().lower()
    if value in {"off", "0", "false", "no"}:
        return False
    if value in {"on", "1", "true", "yes"}:
        return True
    return bound_to_loopback or bool(folders)


def parse_allowed_folders(text: str | None) -> tuple[Path, ...]:
    """``ELEVADR_LOCAL_FILES_FOLDERS``: folders separated by ``;`` (or ``:`` on Linux and macOS) or by new lines.

    Entries must be full paths. A folder that does not exist yet is kept (a drop folder may be mounted later)."""
    if not text or not text.strip():
        return ()
    pieces: list[str] = []
    for line in text.replace("\r", "\n").split("\n"):
        pieces.extend(line.split(os.pathsep) if os.pathsep != ";" else line.split(";"))
    folders: list[Path] = []
    for piece in pieces:
        piece = piece.strip().strip('"')
        if not piece:
            continue
        folder = Path(piece)
        if not folder.is_absolute() and not piece.startswith(("\\\\", "//")):
            raise ValueError(f"ELEVADR_LOCAL_FILES_FOLDERS needs full paths; {piece!r} is not one")
        resolved = _resolve_loose(folder)
        if resolved not in folders:
            folders.append(resolved)
    return tuple(folders)


def _resolve_loose(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except OSError:
        return path


def _key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def is_within(path: Path, folders: tuple[Path, ...]) -> bool:
    """True when ``path`` is one of ``folders`` or inside one. Both sides are compared in resolved, case-normalized form."""
    target = _key(path)
    for folder in folders:
        base = _key(folder)
        if target == base or target.startswith(base.rstrip("\\/") + os.sep):
            return True
    return False


def normalize_path(text: object, *, allow_network: bool = False) -> Path:
    """Turn what the user typed or clicked into an absolute path, or explain why it cannot be used.

    ``allow_network`` is for a backend whose administrator listed the allowed folders: a network share inside one of them is
    the administrator's choice. The folder check still applies afterwards."""
    if not isinstance(text, str) or not text.strip():
        raise LocalFileError("path_required", "Choose a file or folder.")
    value = text.strip()
    if len(value) > MAX_PATH_CHARS or "\x00" in value:
        raise LocalFileError("path_invalid", "That path is not valid.")
    # \\server\share paths make Windows sign in to another computer to read them; refuse them rather than do that silently.
    if value.startswith(("\\\\", "//")) and not allow_network:
        raise LocalFileError("network_path", "Network paths (\\\\server\\share) are not supported. Map the share to a drive letter, or copy the capture to this computer.")
    path = Path(value)  # no variable expansion: the path is used exactly as given
    if not path.is_absolute() and not value.startswith(("\\\\", "//")):
        raise LocalFileError("path_not_absolute", "Use a full path, for example C:\\captures\\site.pcap.")
    return path


def _hidden(info: os.stat_result, name: str) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    if attributes & (_FILE_ATTRIBUTE_HIDDEN | _FILE_ATTRIBUTE_SYSTEM):
        return True
    return name.startswith(".") and sys.platform != "win32"


def list_roots(folders: tuple[Path, ...] = ()) -> list[dict[str, str]]:
    """Places to start browsing. With an allow-list, only those folders; otherwise the user's folders and the drives."""
    if folders:
        return [{"name": folder.name or str(folder), "path": str(folder)} for folder in folders if folder.is_dir()]
    roots: list[dict[str, str]] = []
    home = Path.home()
    for label, name in (("Home", ""), ("Desktop", "Desktop"), ("Downloads", "Downloads"), ("Documents", "Documents")):
        folder = home / name if name else home
        if folder.is_dir():
            roots.append({"name": label, "path": str(folder)})
    if sys.platform == "win32":
        drives: list[str] = []
        listdrives = getattr(os, "listdrives", None)
        if listdrives is not None:
            drives = list(listdrives())
        else:  # Python before 3.12
            drives = [f"{letter}:\\" for letter in string.ascii_uppercase if os.path.exists(f"{letter}:\\")]
        roots.extend({"name": drive, "path": drive} for drive in drives)
    else:
        roots.append({"name": "/", "path": "/"})
        for mount in ("/mnt", "/media", "/Volumes"):
            if os.path.isdir(mount):
                roots.append({"name": mount, "path": mount})
    return roots


def parent_of(path: Path, folders: tuple[Path, ...] = ()) -> str | None:
    """The folder above, or None at the top. With an allow-list, the top is the allowed folder itself."""
    parent = path.parent
    if parent == path:
        return None
    if folders and not is_within(parent, folders):
        return None
    return str(parent)


def _require_allowed(resolved: Path, folders: tuple[Path, ...]) -> None:
    if folders and not is_within(resolved, folders):
        raise LocalFileError("outside_allowed_folders", "That location is not one of the folders that may be opened here.")


def list_directory(path_text: object, folders: tuple[Path, ...] = ()) -> dict[str, Any]:
    """The folders and packet captures in a folder, folders first. Other files are not shown.

    With ``folders`` (an allow-list) only those folders and what is inside them can be listed."""
    path = normalize_path(path_text, allow_network=bool(folders))
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError:
        raise LocalFileError("not_found", "That folder does not exist.") from None
    except OSError:
        raise LocalFileError("unreadable", "That folder cannot be opened.") from None
    _require_allowed(resolved, folders)
    if not resolved.is_dir():
        raise LocalFileError("not_a_folder", "That is a file, not a folder.")
    subfolders: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    truncated = False
    try:
        with os.scandir(resolved) as entries:
            for entry in entries:
                try:
                    info = entry.stat()
                    if _hidden(info, entry.name):
                        continue
                    mode = info.st_mode
                    is_folder = stat.S_ISDIR(mode)
                    is_capture = stat.S_ISREG(mode) and entry.name.lower().endswith(CAPTURE_SUFFIXES)
                    is_report = stat.S_ISREG(mode) and entry.name.lower().endswith(REPORT_SUFFIXES)
                    if not (is_folder or is_capture or is_report):
                        continue
                    # A link inside an allowed folder that points outside it must not be a way out.
                    if folders and entry.is_symlink() and not is_within(_resolve_loose(Path(entry.path)), folders):
                        continue
                    if is_folder:
                        subfolders.append({"name": entry.name, "kind": "folder", "modified": info.st_mtime})
                    else:
                        files.append({"name": entry.name, "kind": "capture" if is_capture else "report", "sizeBytes": info.st_size, "modified": info.st_mtime})
                except OSError:
                    continue  # one unreadable entry does not hide the rest
                if len(subfolders) + len(files) >= MAX_LISTED_ENTRIES:
                    truncated = True
                    break
    except PermissionError:
        raise LocalFileError("permission_denied", "You do not have permission to open that folder.") from None
    except OSError:
        raise LocalFileError("unreadable", "That folder cannot be opened.") from None
    subfolders.sort(key=lambda item: item["name"].lower())
    files.sort(key=lambda item: item["name"].lower())
    return {"path": str(resolved), "parent": parent_of(resolved, folders), "entries": subfolders + files, "truncated": truncated}


def has_capture_magic(first_bytes: bytes) -> bool:
    return first_bytes[:4] in _PCAP_MAGICS or first_bytes[:4] == _PCAPNG_MAGIC


@dataclass(frozen=True)
class ChosenCapture:
    path: Path
    filename: str
    size_bytes: int


def validate_capture(path_text: object, folders: tuple[Path, ...] = ()) -> ChosenCapture:
    """Check that the chosen path is a readable packet capture, by its name, its type and its first bytes.

    With ``folders`` (an allow-list) the file must be inside one of them once links are resolved."""
    path = normalize_path(path_text, allow_network=bool(folders))
    if not path.name.lower().endswith(CAPTURE_SUFFIXES):
        raise LocalFileError("not_a_capture", "Choose a .pcap or .pcapng file.")
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError:
        raise LocalFileError("not_found", "That file does not exist.") from None
    except OSError:
        raise LocalFileError("unreadable", "That file cannot be opened.") from None
    _require_allowed(resolved, folders)
    try:
        info = resolved.stat()
        if not stat.S_ISREG(info.st_mode):
            raise LocalFileError("not_a_capture", "That is not a regular file.")
        if info.st_size < 24:
            raise LocalFileError("not_a_capture", "That file is too small to be a packet capture.")
        with resolved.open("rb") as handle:
            head = handle.read(4)
    except PermissionError:
        raise LocalFileError("permission_denied", "You do not have permission to read that file.") from None
    except OSError:
        raise LocalFileError("unreadable", "That file cannot be opened.") from None
    if not has_capture_magic(head):
        raise LocalFileError("not_a_capture", "That file does not look like a packet capture (its header is not pcap or pcapng).")
    return ChosenCapture(path=resolved, filename=path.name, size_bytes=info.st_size)


def validate_report_file(path_text: object, folders: tuple[Path, ...] = ()) -> ChosenCapture:
    """Check that the chosen path is a saved report: a ``.json`` file small enough to open that starts like a JSON object.

    Whether it is really an eleVADR report is decided when it is opened, with a message that says what is wrong."""
    path = normalize_path(path_text, allow_network=bool(folders))
    if not path.name.lower().endswith(REPORT_SUFFIXES):
        raise LocalFileError("not_a_report", "Choose a .json report file.")
    try:
        resolved = path.resolve(strict=True)
    except FileNotFoundError:
        raise LocalFileError("not_found", "That file does not exist.") from None
    except OSError:
        raise LocalFileError("unreadable", "That file cannot be opened.") from None
    _require_allowed(resolved, folders)
    try:
        info = resolved.stat()
        if not stat.S_ISREG(info.st_mode):
            raise LocalFileError("not_a_report", "That is not a regular file.")
        if info.st_size < 2:
            raise LocalFileError("not_a_report", "That file is empty.")
        if info.st_size > MAX_REPORT_BYTES:
            raise LocalFileError("report_too_large", f"That report is {info.st_size / 1024**2:,.0f} MB, more than the {MAX_REPORT_BYTES // 1024**2} MB a report can be opened at.")
        with resolved.open("rb") as handle:
            head = handle.read(64)
    except PermissionError:
        raise LocalFileError("permission_denied", "You do not have permission to read that file.") from None
    except OSError:
        raise LocalFileError("unreadable", "That file cannot be opened.") from None
    if not head.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"{"):
        raise LocalFileError("not_a_report", "That file does not look like an eleVADR report (a report is a JSON object).")
    return ChosenCapture(path=resolved, filename=path.name, size_bytes=info.st_size)


def kind_of(path_text: object) -> str | None:
    """``"capture"`` or ``"report"`` from the file name, or None for anything else."""
    name = str(path_text).lower()
    if name.endswith(CAPTURE_SUFFIXES):
        return "capture"
    if name.endswith(REPORT_SUFFIXES):
        return "report"
    return None


def link_or_copy(source: Path, destination: Path) -> str:
    """Make ``destination`` hold the capture without copying when possible (a hard link on the same drive).

    Returns ``"linked"`` or ``"copied"``. The original file is never modified or moved."""
    try:
        os.link(source, destination)
        return "linked"
    except OSError:
        import shutil

        shutil.copyfile(source, destination)
        return "copied"
