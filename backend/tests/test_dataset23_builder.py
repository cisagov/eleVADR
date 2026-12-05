from __future__ import annotations

import hashlib
import json

from backend.regression import dataset23_fixture_builder as b


def test_builder_is_deterministic(tmp_path):
    first = b.build_fixture(tmp_path / "a.pcap")
    second = b.build_fixture(tmp_path / "b.pcap")
    assert hashlib.sha256(first.read_bytes()).digest() == hashlib.sha256(second.read_bytes()).digest()


def test_capture_has_each_baseline_protocol(tmp_path):
    data = b.build_fixture(tmp_path / "a.pcap").read_bytes()
    assert data.count(b"GET /status") == b.ROUNDS
    assert data.count(b"hmi-01") >= b.ROUNDS


def test_context_knows_every_host():
    ctx = json.loads(b.CONTEXT.read_text(encoding="utf-8"))
    known = {a["ip"] for a in ctx["assets"]}
    assert {b.ENG_IP, b.DNS_IP, b.NTP_IP, b.PLC_IP, b.HMI_IP} <= known
