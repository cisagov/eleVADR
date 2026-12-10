"""Streaming multipart/form-data reader that never holds an upload in memory.

The stdlib email parser buffers the whole body and then makes a second (decoded) copy of every part,
so one 256 MB capture could need several hundred MB of RAM. This reader scans the body in fixed-size
chunks. Parts named in ``file_fields`` are written straight to disk inside a caller-supplied private
directory; every other part is kept in memory but capped at ``max_field_bytes``.

Only identity transfer encodings (absent, 7bit, 8bit, binary) are accepted, which is what browsers and
``curl`` send for file uploads.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from email.message import Message
from email.parser import BytesHeaderParser
from email.policy import default
from pathlib import Path
from typing import Any

CHUNK_BYTES = 1024 * 1024
MAX_PART_HEADER_BYTES = 16 * 1024
MAX_PARTS = 64
_IDENTITY_ENCODINGS = {"", "7bit", "8bit", "binary"}


class MultipartError(ValueError):
    """The body is not a well-formed multipart/form-data message."""


@dataclass(slots=True)
class FormPart:
    name: str
    filename: str | None = None
    value: bytes | None = None  # small fields
    path: Path | None = None  # file fields (streamed to disk)
    size: int = 0


def _boundary(content_type: str) -> bytes:
    holder = Message()
    holder["Content-Type"] = content_type
    if holder.get_content_type() != "multipart/form-data":
        raise MultipartError("PCAP analysis requires multipart/form-data")
    boundary = holder.get_boundary()
    if not boundary or len(boundary) > 200:
        raise MultipartError("Multipart request has no usable boundary")
    return boundary.encode("ascii", errors="strict")


def _suffix_for(filename: str | None) -> str:
    return ".pcapng" if (filename or "").lower().endswith(".pcapng") else ".pcap"


def parse_multipart(
    rfile: Any,
    length: int,
    content_type: str,
    *,
    file_dir: Path,
    file_fields: frozenset[str] = frozenset({"file"}),
    max_field_bytes: int = 16 * 1024 * 1024,
    sanitize_filename: Any = None,
    max_seconds: float | None = None,
) -> dict[str, FormPart]:
    """Read exactly ``length`` bytes from ``rfile`` and return the parts keyed by field name."""
    try:
        boundary = _boundary(content_type)
    except UnicodeEncodeError as exc:
        raise MultipartError("Multipart boundary is not valid ASCII") from exc
    delimiter = b"\r\n--" + boundary
    tail_keep = len(delimiter) + 4  # enough to recognise a delimiter that straddles two chunks
    remaining = length
    deadline = time.monotonic() + max_seconds if max_seconds else None
    parts: dict[str, FormPart] = {}
    # A leading CRLF lets the very first delimiter match like every other one (preamble is ignored).
    buffer = bytearray(b"\r\n")
    state = "preamble"
    current: FormPart | None = None
    handle: Any = None
    closed = False

    def fill() -> bool:
        nonlocal remaining
        if remaining <= 0:
            return False
        if deadline is not None and time.monotonic() > deadline:
            raise MultipartError("The upload took too long and was cancelled")
        try:
            chunk = rfile.read(min(CHUNK_BYTES, remaining))
        except OSError as exc:  # includes socket timeouts from a stalled client
            raise MultipartError("Request body was not received in time") from exc
        if not chunk:
            raise MultipartError("Upload ended before Content-Length bytes were received")
        remaining -= len(chunk)
        buffer.extend(chunk)
        return True

    def finish_part() -> None:
        nonlocal current, handle
        if handle is not None:
            handle.flush()
            handle.close()
            handle = None
        current = None

    def parse_headers(raw: bytes) -> FormPart:
        message = BytesHeaderParser(policy=default).parsebytes(raw + b"\r\n\r\n")
        encoding = str(message.get("content-transfer-encoding", "")).strip().lower()
        if encoding not in _IDENTITY_ENCODINGS:
            raise MultipartError("Encoded multipart parts are not supported")
        name = message.get_param("name", header="content-disposition")
        if not isinstance(name, str) or not name:
            raise MultipartError("Multipart part is missing a field name")
        filename = message.get_filename()
        if filename is not None and sanitize_filename is not None:
            filename = sanitize_filename(filename)
        return FormPart(name=name, filename=filename)

    try:
        while True:
            if state == "preamble":
                index = buffer.find(delimiter)
                if index < 0:
                    del buffer[: max(0, len(buffer) - tail_keep)]
                    if not fill():
                        raise MultipartError("Multipart body has no opening boundary")
                    continue
                del buffer[: index + len(delimiter)]
                state = "after-delimiter"
            elif state == "after-delimiter":
                while len(buffer) < 2 and fill():
                    pass
                if buffer[:2] == b"--":
                    closed = True
                    break
                if buffer[:2] != b"\r\n":
                    # Transport padding (spaces/tabs) may follow the boundary on the same line.
                    while b"\r\n" not in buffer and len(buffer) < 1024 and fill():
                        pass
                    end = buffer.find(b"\r\n")
                    if end < 0 or buffer[:end].strip(b" \t"):
                        raise MultipartError("Malformed multipart boundary line")
                    del buffer[: end + 2]
                else:
                    del buffer[:2]
                state = "headers"
            elif state == "headers":
                end = buffer.find(b"\r\n\r\n")
                if end < 0:
                    if len(buffer) > MAX_PART_HEADER_BYTES:
                        raise MultipartError("Multipart part headers are too large")
                    if not fill():
                        raise MultipartError("Multipart body ended inside part headers")
                    continue
                if len(parts) >= MAX_PARTS:
                    raise MultipartError("Multipart request has too many parts")
                current = parse_headers(bytes(buffer[:end]))
                del buffer[: end + 4]
                if current.name in parts:
                    raise MultipartError(f"Duplicate multipart field '{current.name}'")
                if current.name in file_fields:
                    file_dir.mkdir(parents=True, exist_ok=True)
                    current.path = file_dir / f"upload{_suffix_for(current.filename)}"
                    handle = current.path.open("wb")
                else:
                    current.value = b""
                parts[current.name] = current
                state = "body"
            else:  # body
                index = buffer.find(delimiter)
                end_of_data = index if index >= 0 else max(0, len(buffer) - tail_keep)
                data = bytes(buffer[:end_of_data])
                del buffer[:end_of_data]
                if data:
                    assert current is not None
                    current.size += len(data)
                    if handle is not None:
                        handle.write(data)
                    else:
                        if current.size > max_field_bytes:
                            raise MultipartError(f"Multipart field '{current.name}' is too large")
                        current.value = (current.value or b"") + data
                if index >= 0:
                    del buffer[: len(delimiter)]
                    finish_part()
                    state = "after-delimiter"
                elif not fill():
                    raise MultipartError("Multipart body ended before the closing boundary")
    except BaseException:
        if handle is not None:
            handle.close()
        raise
    if not closed:
        raise MultipartError("Multipart body ended before the closing boundary")
    # Epilogue: consume what the client still sends so the connection stays usable, keeping nothing.
    while remaining > 0:
        try:
            chunk = rfile.read(min(CHUNK_BYTES, remaining))
        except OSError:
            break
        if not chunk:
            break
        remaining -= len(chunk)
    return parts
