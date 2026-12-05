"""Dataset 21: legacy-services replacement for the unrecoverable frozen Dataset 02.

Deterministic stdlib-only PCAP builder.  It reuses the Dataset 02 detection
context (same asset inventory) and generates cleartext FTP credentials, a burst
of HTTP 401 basic-auth failures, legacy remote-access/database/VPN/IRC service
sessions, and one device missing from the inventory.

What Zeek actually reports for this capture is established by running
``python -m backend.regression.dataset21_runner --record`` on a machine with
Docker, then reviewing the output.  Nothing is asserted until that review.
"""
from __future__ import annotations

import base64
import struct
from pathlib import Path

from backend.regression.dataset17_fixture_builder import _tcp_conversation

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures" / "21_legacy_services.pcap"
CONTEXT = ROOT / "fixtures" / "02_legacy_high_risk_context.json"
MANIFEST = ROOT / "fixtures" / "21_legacy_services_manifest.json"
OBSERVED = ROOT / "fixtures" / "21_legacy_services_observed.json"

START = 1_760_000_000.0
WS_IP, WS_MAC = "10.30.0.50", "02:00:00:00:00:10"
ROGUE_IP, ROGUE_MAC = "10.30.0.77", "02:00:00:00:00:77"
RDP_CLIENT_IP, RDP_CLIENT_MAC = "10.30.0.99", "02:00:00:00:00:99"
SERVERS = {
    "ftp": ("10.40.0.10", "02:00:00:00:00:20", 21),
    "telnet": ("10.40.0.11", "02:00:00:00:00:21", 23),
    "smb": ("10.40.0.12", "02:00:00:00:00:22", 445),
    "http": ("10.40.0.12", "02:00:00:00:00:22", 80),
    "rdp": ("10.40.0.15", "02:00:00:00:00:25", 3389),
    "mssql": ("10.40.0.20", "02:00:00:00:00:30", 1433),
    "vnc": ("10.40.0.21", "02:00:00:00:00:31", 5900),
    "pptp": ("10.40.0.22", "02:00:00:00:00:32", 1723),
    "irc": ("10.40.0.23", "02:00:00:00:00:33", 6667),
}
FTP_USER, FTP_PASSWORD = "plantadmin", "Winter-2024-FTP!"
HTTP_USER, HTTP_PASSWORD = "operator", "Spring-HMI-pw1"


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


def _session(packets, *, ts, src_ip, src_mac, service, sport, ident, client=b"", server=b""):
    server_ip, server_mac, dport = SERVERS[service]
    _tcp_conversation(
        packets, ts=ts, client_ip=src_ip, server_ip=server_ip, client_mac=src_mac,
        server_mac=server_mac, sport=sport, dport=dport, ident_base=ident,
        client_payload=client, server_payload=server,
    )


def _basic_auth_request(user: str, password: str) -> bytes:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return (
        f"GET /admin HTTP/1.1\r\nHost: legacy-smb\r\nUser-Agent: legacy-tool/1.0\r\n"
        f"Authorization: Basic {token}\r\nConnection: close\r\n\r\n"
    ).encode()


_HTTP_401 = (
    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"hmi\"\r\n"
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)


def build_fixture(path: Path = FIXTURE) -> Path:
    packets: list[tuple[float, bytes]] = []
    t = START
    ident = 100
    # Cleartext FTP login (credentials visible to Zeek's ftp.log).
    _session(
        packets, ts=t, src_ip=WS_IP, src_mac=WS_MAC, service="ftp", sport=40021, ident=ident,
        client=f"USER {FTP_USER}\r\nPASS {FTP_PASSWORD}\r\n".encode(),
        server=b"331 Password required\r\n230 User logged in\r\n",
    )
    # Repeated HTTP basic-auth failures inside one minute (brute-force pattern).
    for i in range(7):
        ident += 20
        _session(
            packets, ts=t + 10 + i * 4, src_ip=WS_IP, src_mac=WS_MAC, service="http",
            sport=41000 + i, ident=ident,
            client=_basic_auth_request(HTTP_USER, f"{HTTP_PASSWORD}{i}"), server=_HTTP_401,
        )
    # Legacy / high-risk service sessions from the engineering workstation.
    payloads = {
        "telnet": (b"admin\r\n", b"login: "),
        "smb": (b"\x00\x00\x00\x2f\xffSMB\x72" + b"\x00" * 38, b"\x00\x00\x00\x20\xffSMB\x72" + b"\x00" * 28),
        "rdp": (b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00", b""),
        "mssql": (b"\x12\x01\x00\x34\x00\x00\x01\x00" + b"\x00" * 44, b""),
        "vnc": (b"RFB 003.008\n", b"RFB 003.008\n"),
        "pptp": (b"\x00\x9c\x00\x01\x1a\x2b\x3c\x4d\x00\x01\x00\x00" + b"\x00" * 144, b""),
        "irc": (b"NICK ws50\r\nUSER ws50 0 * :ws50\r\n", b":irc 001 ws50 :Welcome\r\n"),
    }
    for index, (service, (client, server)) in enumerate(payloads.items()):
        ident += 20
        src_ip, src_mac = (RDP_CLIENT_IP, RDP_CLIENT_MAC) if service == "rdp" else (WS_IP, WS_MAC)
        _session(
            packets, ts=t + 60 + index * 3, src_ip=src_ip, src_mac=src_mac, service=service,
            sport=42000 + index, ident=ident, client=client, server=server,
        )
    # Device that is not in the asset inventory.
    ident += 20
    _session(packets, ts=t + 100, src_ip=ROGUE_IP, src_mac=ROGUE_MAC, service="ftp", sport=43000, ident=ident)
    _write_pcap(path, packets)
    return path


if __name__ == "__main__":
    print(build_fixture())
