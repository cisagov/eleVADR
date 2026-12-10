from __future__ import annotations

import hashlib
import json
import struct

from backend.regression import dataset22_fixture_builder as b
from backend.regression.dataset15_fixture_builder import _checksum, _ip


def _frames(path):
    data = path.read_bytes()
    offset = 24
    while offset < len(data):
        length = struct.unpack("<I", data[offset + 8:offset + 12])[0]
        yield data[offset + 16:offset + 16 + length]
        offset += 16 + length


def test_builder_is_deterministic(tmp_path):
    first = b.build_fixture(tmp_path / "a.pcap")
    second = b.build_fixture(tmp_path / "b.pcap")
    assert hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(second.read_bytes()).digest()


def test_ipv6_tcp_checksums_are_valid(tmp_path):
    seen = 0
    for frame in _frames(b.build_fixture(tmp_path / "a.pcap")):
        if frame[12:14] != b"\x86\xdd":
            continue
        ip6, tcp = frame[14:54], frame[54:]
        pseudo = ip6[8:40] + struct.pack("!IBBBB", len(tcp), 0, 0, 0, 6)
        assert _checksum(pseudo + tcp) == 0
        seen += 1
    assert seen == 8


def test_icmp_checksums_and_upload_size(tmp_path):
    icmp = upload = 0
    for frame in _frames(b.build_fixture(tmp_path / "a.pcap")):
        if frame[12:14] == b"\x08\x00" and frame[23] == 1:
            assert _checksum(frame[34:]) == 0
            icmp += 1
        if frame[12:14] == b"\x08\x00" and frame[23] == 6 and frame[30:34] == _ip(b.UPLOAD_IP):
            upload += len(frame[54:])
    assert icmp == 28
    assert upload > b.UPLOAD_BYTES


def test_context_policy_lowers_thresholds():
    ctx = json.loads(b.CONTEXT.read_text(encoding="utf-8"))
    assert ctx["modulePolicies"]["large_outbound_http_uploads"]["minimum_upload_bytes"] < b.UPLOAD_BYTES
