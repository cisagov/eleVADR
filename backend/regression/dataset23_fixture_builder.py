"""Dataset 23: mixed-OT baseline replacement for the unrecoverable frozen Dataset 01.

Deterministic stdlib-only builder.  An engineering workstation talks to trusted
DNS and NTP, reads a PLC over Modbus and browses the HMI over HTTP, repeated
in three rounds.  This is ordinary traffic that must stay quiet apart from the
structural findings the context already implies (cross-segment control and
cleartext HTTP).  It reuses the Dataset 01 detection context.

Expected findings are established with
``python -m backend.regression.dataset23_runner --record`` and reviewed by hand.
"""
from __future__ import annotations

import struct
from pathlib import Path

from backend.regression.dataset15_fixture_builder import _modbus_adu, _tcp_session
from backend.regression.dataset16_fixture_builder import _dns_query, _dns_response, _ntp_packet, _udp_pair
from backend.regression.dataset17_fixture_builder import _tcp_conversation

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures" / "23_mixed_ot_baseline.pcap"
CONTEXT = ROOT / "fixtures" / "01_mixed_ot_baseline_context.json"
MANIFEST = ROOT / "fixtures" / "23_mixed_ot_baseline_manifest.json"
OBSERVED = ROOT / "fixtures" / "23_mixed_ot_baseline_observed.json"

START = 1_760_001_000.0
ENG_IP, ENG_MAC = "10.10.0.10", "02:00:00:00:10:10"
DNS_IP, DNS_MAC = "10.10.0.53", "02:00:00:00:10:53"
NTP_IP, NTP_MAC = "10.10.0.123", "02:00:00:00:10:7b"
PLC_IP, PLC_MAC = "10.20.0.20", "02:00:00:00:20:20"
HMI_IP, HMI_MAC = "10.20.0.30", "02:00:00:00:20:30"
ROUNDS = 3
ROUND_SECONDS = 90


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


def build_fixture(path: Path = FIXTURE) -> Path:
    packets: list[tuple[float, bytes]] = []
    for n in range(ROUNDS):
        t = START + n * ROUND_SECONDS
        base = 100 + n * 200
        _udp_pair(
            packets, ts=t, client_ip=ENG_IP, server_ip=DNS_IP, client_mac=ENG_MAC, server_mac=DNS_MAC,
            client_port=53000 + n, server_port=53, request=_dns_query("hmi-01.plant.local", 0x1000 + n),
            response=_dns_response("hmi-01.plant.local", 0x1000 + n, HMI_IP), ident=base,
        )
        _udp_pair(
            packets, ts=t + 5, client_ip=ENG_IP, server_ip=NTP_IP, client_mac=ENG_MAC, server_mac=NTP_MAC,
            client_port=12300 + n, server_port=123, request=_ntp_packet(mode=3, transmit=1000 + n),
            response=_ntp_packet(mode=4, originate=1000 + n, receive=2000 + n, transmit=3000 + n), ident=base + 10,
        )
        _tcp_session(
            packets, ts=t + 10, client_ip=ENG_IP, server_ip=PLC_IP, client_mac=ENG_MAC, server_mac=PLC_MAC,
            sport=50200 + n, request=_modbus_adu(n + 1, 3, 0, 4), response=_modbus_adu(n + 1, 3, 0, 4),
            ident_base=base + 20,
        )
        _tcp_conversation(
            packets, ts=t + 15, client_ip=ENG_IP, server_ip=HMI_IP, client_mac=ENG_MAC, server_mac=HMI_MAC,
            sport=50300 + n, dport=80, ident_base=base + 40,
            client_payload=b"GET /status HTTP/1.1\r\nHost: hmi-01\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\nConnection: close\r\n\r\n",
            server_payload=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
        )
    _write_pcap(path, packets)
    return path


if __name__ == "__main__":
    print(build_fixture())
