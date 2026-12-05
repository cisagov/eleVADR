"""Dataset 22: outbound/IPv6/ICMP replacement for the unrecoverable frozen Dataset 03.

Deterministic stdlib-only builder.  Traffic: a 200 KiB HTTP POST from an OT
host to an unapproved public address, periodic fixed-size ICMP echo (90 s apart so Zeek logs one conn row each), IPv6
Modbus inside an IPv4-only OT policy, and UDP/443 (QUIC-like) from OT.  QUIC is
sent as an opaque UDP/443 flow, which exercises the port-heuristic path only;
Zeek's QUIC analyzer would need a cryptographically valid Initial packet.

Expected findings are established with
``python -m backend.regression.dataset22_runner --record`` on a machine with
Docker and then reviewed by hand.
"""
from __future__ import annotations

import struct
from pathlib import Path

from backend.regression.dataset15_fixture_builder import (
    _checksum, _ethernet, _ip, _ipv4, _modbus_adu, _tcp_frame, _udp,
)

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures" / "22_outbound_ipv6_icmp.pcap"
CONTEXT = ROOT / "fixtures" / "22_outbound_ipv6_icmp_context.json"
MANIFEST = ROOT / "fixtures" / "22_outbound_ipv6_icmp_manifest.json"
OBSERVED = ROOT / "fixtures" / "22_outbound_ipv6_icmp_observed.json"

START = 1_760_002_000.0
OPS_IP, OPS_MAC = "10.50.0.25", "02:00:00:00:50:25"
GW_MAC = "02:00:00:00:50:01"
OPS6_IP = "fd00:50::25"
PLC6_IP, PLC6_MAC = "fd00:60::20", "02:00:00:00:60:20"
UPLOAD_IP, ICMP_IP, UDP_IP = "1.1.1.1", "8.8.8.8", "8.8.4.4"
UPLOAD_BYTES = 200 * 1024
MSS = 1400


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> None:
    packets.sort(key=lambda item: item[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            handle.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            handle.write(frame)


def _http_post(packets: list[tuple[float, bytes]], ts: float) -> None:
    body = bytes((i * 7 + 13) % 251 for i in range(UPLOAD_BYTES))
    head = (
        f"POST /ingest HTTP/1.1\r\nHost: {UPLOAD_IP}\r\nUser-Agent: python-requests/2.31\r\n"
        f"Content-Type: application/octet-stream\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode()
    data = head + body
    sport, dport = 44444, 80
    cseq, sseq = 5000, 9000
    ident = 1000

    def add(delta, c2s, seq, ack, flags, payload=b""):
        nonlocal ident
        ident += 1
        if c2s:
            frame = _tcp_frame(OPS_IP, UPLOAD_IP, OPS_MAC, GW_MAC, sport, dport, seq, ack, flags, payload, ident)
        else:
            frame = _tcp_frame(UPLOAD_IP, OPS_IP, GW_MAC, OPS_MAC, dport, sport, seq, ack, flags, payload, ident)
        packets.append((ts + delta, frame))

    add(0.000, True, cseq, 0, 0x02)
    add(0.010, False, sseq, cseq + 1, 0x12)
    add(0.020, True, cseq + 1, sseq + 1, 0x10)
    offset, delta = 0, 0.030
    while offset < len(data):
        chunk = data[offset:offset + MSS]
        add(delta, True, cseq + 1 + offset, sseq + 1, 0x18, chunk)
        offset += len(chunk)
        delta += 0.001
        if (offset // MSS) % 20 == 0:
            add(delta, False, sseq + 1, cseq + 1 + offset, 0x10)
            delta += 0.001
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    cend = cseq + 1 + len(data)
    add(delta, False, sseq + 1, cend, 0x18, response)
    add(delta + 0.010, True, cend, sseq + 1 + len(response), 0x11)
    add(delta + 0.020, False, sseq + 1 + len(response), cend + 1, 0x11)
    add(delta + 0.030, True, cend + 1, sseq + 2 + len(response), 0x10)


def _icmp(kind: int, ident: int, seq: int) -> bytes:
    payload = bytes((i + seq) % 256 for i in range(56))
    body = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + payload
    return struct.pack("!BBHHH", kind, 0, _checksum(body), ident, seq) + payload


def _icmp_series(packets: list[tuple[float, bytes]], ts: float) -> None:
    for i in range(14):
        t = ts + i * 90  # >60s apart: Zeek ends an ICMP flow after ~60s idle, so each ping must be its own conn.log row
        packets.append((t, _ethernet(OPS_MAC, GW_MAC, 0x0800, _ipv4(OPS_IP, ICMP_IP, 1, _icmp(8, 0x22, i), 2000 + 2 * i))))
        packets.append((t + 0.02, _ethernet(GW_MAC, OPS_MAC, 0x0800, _ipv4(ICMP_IP, OPS_IP, 1, _icmp(0, 0x22, i), 2001 + 2 * i))))


def _ipv6_tcp(src, dst, src_mac, dst_mac, sport, dport, seq, ack, flags, payload=b"") -> bytes:
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 64240, 0, 0)
    pseudo = _ip(src) + _ip(dst) + struct.pack("!IBBBB", len(header) + len(payload), 0, 0, 0, 6)
    csum = _checksum(pseudo + header + payload)
    tcp = header[:16] + struct.pack("!H", csum) + header[18:] + payload
    ip6 = struct.pack("!IHBB", 0x60000000, len(tcp), 6, 64) + _ip(src) + _ip(dst) + tcp
    return _ethernet(src_mac, dst_mac, 0x86DD, ip6)


def _ipv6_modbus(packets: list[tuple[float, bytes]], ts: float) -> None:
    req, resp = _modbus_adu(1, 3, 0, 1), _modbus_adu(1, 3, 0, 1)
    sport, dport, cseq, sseq = 45000, 502, 7000, 8000
    steps = [
        (0.00, True, cseq, 0, 0x02, b""),
        (0.01, False, sseq, cseq + 1, 0x12, b""),
        (0.02, True, cseq + 1, sseq + 1, 0x10, b""),
        (0.03, True, cseq + 1, sseq + 1, 0x18, req),
        (0.04, False, sseq + 1, cseq + 1 + len(req), 0x18, resp),
        (0.05, True, cseq + 1 + len(req), sseq + 1 + len(resp), 0x11, b""),
        (0.06, False, sseq + 1 + len(resp), cseq + 2 + len(req), 0x11, b""),
        (0.07, True, cseq + 2 + len(req), sseq + 2 + len(resp), 0x10, b""),
    ]
    for delta, c2s, seq, ack, flags, payload in steps:
        if c2s:
            frame = _ipv6_tcp(OPS6_IP, PLC6_IP, OPS_MAC, PLC6_MAC, sport, dport, seq, ack, flags, payload)
        else:
            frame = _ipv6_tcp(PLC6_IP, OPS6_IP, PLC6_MAC, OPS_MAC, dport, sport, seq, ack, flags, payload)
        packets.append((ts + delta, frame))


def build_fixture(path: Path = FIXTURE) -> Path:
    packets: list[tuple[float, bytes]] = []
    _icmp_series(packets, START)
    _http_post(packets, START + 20)
    _ipv6_modbus(packets, START + 40)
    for i in range(3):
        blob = bytes((i * 31 + j) % 256 for j in range(1200))
        packets.append((START + 60 + i, _ethernet(OPS_MAC, GW_MAC, 0x0800, _udp(OPS_IP, UDP_IP, 50000 + i, 443, blob, 3000 + i))))
        packets.append((START + 60.05 + i, _ethernet(GW_MAC, OPS_MAC, 0x0800, _udp(UDP_IP, OPS_IP, 443, 50000 + i, blob[:300], 3100 + i))))
    _write_pcap(path, packets)
    return path


if __name__ == "__main__":
    print(build_fixture())
