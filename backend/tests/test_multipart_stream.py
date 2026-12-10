"""The streaming upload reader must match the stdlib parser and never hold an upload in memory."""
from __future__ import annotations

import io
import random
from email.parser import BytesParser
from email.policy import default
from pathlib import Path

import pytest

from backend.integration.multipart_stream import MultipartError, parse_multipart


def _build(boundary: bytes, fields, preamble: bytes = b"", epilogue: bytes = b"") -> bytes:
    body = preamble
    for name, filename, data in fields:
        body += b"--" + boundary + b"\r\n"
        disposition = f'Content-Disposition: form-data; name="{name}"' + (f'; filename="{filename}"' if filename else "")
        body += disposition.encode() + b"\r\n"
        if filename:
            body += b"Content-Type: application/octet-stream\r\n"
        body += b"\r\n" + data + b"\r\n"
    return body + b"--" + boundary + b"--\r\n" + epilogue


class _Trickle(io.BytesIO):
    """Delivers a few bytes per read, like a slow network."""

    def read(self, size=-1):
        return super().read(min(size, 7) if size > 0 else size)


def _parse(body: bytes, boundary: bytes, tmp_path: Path, stream=None, **kw):
    return parse_multipart(
        stream or io.BytesIO(body), len(body), "multipart/form-data; boundary=" + boundary.decode(),
        file_dir=tmp_path, **kw,
    )


def test_matches_the_stdlib_parser(tmp_path) -> None:
    body = _build(b"B", [("profile", None, b"{}"), ("file", "a.pcap", bytes(range(256)) * 50)])
    message = BytesParser(policy=default).parsebytes(
        b"Content-Type: multipart/form-data; boundary=B\r\nMIME-Version: 1.0\r\n\r\n" + body
    )
    expected = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True) for p in message.iter_parts()}
    parts = _parse(body, b"B", tmp_path)
    assert parts["file"].path.read_bytes() == expected["file"]
    assert parts["profile"].value == expected["profile"]


@pytest.mark.parametrize("seed", range(40))
def test_random_payloads_survive_any_chunking_and_delimiter_lookalikes(tmp_path, seed) -> None:
    rng = random.Random(seed)
    boundary = b"----WebKitFormBoundary" + bytes(rng.choices(b"abcXYZ019", k=rng.randint(3, 30)))
    data = bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 1, 5, 100, 5000, 70000])))
    if seed % 3 == 0:
        data += b"\r\n--" + boundary[: rng.randint(1, len(boundary) - 1)]  # almost, but not, the delimiter
    name = "dir/../x.pcapng" if seed % 2 else "a.pcap"
    body = _build(boundary, [("profile", None, b'{"a":1}'), ("file", name, data), ("evidenceToken", None, b"")],
                  preamble=b"junk\r\n" if seed % 5 == 0 else b"", epilogue=b"zz" if seed % 4 == 0 else b"")
    for stream in (io.BytesIO(body), _Trickle(body)):
        out = tmp_path / f"{seed}-{type(stream).__name__}"
        parts = _parse(body, boundary, out, stream, sanitize_filename=lambda n: n.rsplit("/", 1)[-1])
        assert parts["profile"].value == b'{"a":1}' and parts["evidenceToken"].value == b""
        assert parts["file"].path.read_bytes() == data
        assert parts["file"].path.suffix == (".pcapng" if seed % 2 else ".pcap")
        assert parts["file"].path.parent == out, "uploads land only in the caller's directory"


@pytest.mark.parametrize("body", [
    b"nothing here",
    b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nxx",
    _build(b"B", [("file", "a.pcap", b"x" * 10)])[:-5],
])
def test_malformed_bodies_are_rejected(tmp_path, body) -> None:
    with pytest.raises(MultipartError):
        _parse(body, b"B", tmp_path)


def test_small_fields_are_capped_and_encoded_parts_refused(tmp_path) -> None:
    with pytest.raises(MultipartError, match="too large"):
        _parse(_build(b"B", [("profile", None, b"x" * 100)]), b"B", tmp_path, max_field_bytes=10)
    encoded = (b"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.pcap\"\r\n"
               b"Content-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--B--\r\n")
    with pytest.raises(MultipartError, match="Encoded"):
        _parse(encoded, b"B", tmp_path)


def test_a_duplicate_field_is_refused(tmp_path) -> None:
    with pytest.raises(MultipartError, match="Duplicate"):
        _parse(_build(b"B", [("profile", None, b"1"), ("profile", None, b"2")]), b"B", tmp_path)
