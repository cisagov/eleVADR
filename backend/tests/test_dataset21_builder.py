from __future__ import annotations

import hashlib

from backend.regression import dataset21_fixture_builder as b


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_builder_is_deterministic(tmp_path):
    first = b.build_fixture(tmp_path / "a.pcap")
    second = b.build_fixture(tmp_path / "b.pcap")
    assert _digest(first) == _digest(second)


def test_capture_contains_expected_traffic(tmp_path):
    data = b.build_fixture(tmp_path / "a.pcap").read_bytes()
    assert data[:4] == bytes.fromhex("d4c3b2a1")
    assert b.FTP_PASSWORD.encode() in data
    assert data.count(b"401 Unauthorized") == 7
    assert b"RFB 003.008" in data and b"NICK ws50" in data


def test_shared_context_has_every_server():
    import json

    ctx = json.loads(b.CONTEXT.read_text(encoding="utf-8"))
    known = {a["ip"] for a in ctx["assets"]}
    for ip, _mac, _port in b.SERVERS.values():
        assert ip in known
    assert b.ROGUE_IP not in known
