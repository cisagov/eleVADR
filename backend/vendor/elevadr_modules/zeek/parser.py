from __future__ import annotations

import csv
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from elevadr_modules.models import AnalysisContext
from elevadr_modules.zeek.rowstore import RowStore


COMMON_FLOW_FIELDS = {
    "ts": "timestamp",
    "uid": "uid",
    "id.orig_h": "source_ip",
    "id.orig_p": "source_port",
    "id.resp_h": "destination_ip",
    "id.resp_p": "destination_port",
}


NORMALIZERS = {
    "conn": {
        **COMMON_FLOW_FIELDS,
        "proto": "protocol",
        "service": "service",
        "duration": "duration",
        "orig_bytes": "source_bytes",
        "resp_bytes": "destination_bytes",
        "conn_state": "zeek_state",
        "history": "history",
        "orig_pkts": "source_packets",
        "resp_pkts": "destination_packets",
    },
    "dns": {**COMMON_FLOW_FIELDS, "query": "query", "qtype_name": "qtype_name", "rcode_name": "rcode_name"},
    "http": {**COMMON_FLOW_FIELDS},
    "quic": {**COMMON_FLOW_FIELDS},
    "socks": {**COMMON_FLOW_FIELDS, "user": "username"},
    "weird": {**COMMON_FLOW_FIELDS, "name": "name", "addl": "additional", "notice": "notice", "source": "weird_source"},
    "ftp": {**COMMON_FLOW_FIELDS, "user": "username", "command": "command", "reply_code": "reply_code"},
    "tftp": {**COMMON_FLOW_FIELDS, "fname": "filename", "wrq": "wrq", "mode": "mode", "size": "size"},
    "smtp": {**COMMON_FLOW_FIELDS},
    "telnet": {**COMMON_FLOW_FIELDS, "user": "username"},
    "login": {**COMMON_FLOW_FIELDS, "user": "username"},
    "ssh": {**COMMON_FLOW_FIELDS},
    "kerberos": {**COMMON_FLOW_FIELDS},
    "ntlm": {**COMMON_FLOW_FIELDS},
    "ldap": {**COMMON_FLOW_FIELDS},
    "ldap_bind": {**COMMON_FLOW_FIELDS},
    "ldap_search": {**COMMON_FLOW_FIELDS},
    "smb": {**COMMON_FLOW_FIELDS},
    "smb_mapping": {**COMMON_FLOW_FIELDS},
    "smb_files": {**COMMON_FLOW_FIELDS},
    "smb_cmd": {**COMMON_FLOW_FIELDS},
    "dce_rpc": {**COMMON_FLOW_FIELDS, "endpoint": "endpoint", "operation": "operation"},
    "rdp": {**COMMON_FLOW_FIELDS},
    "ssdp": {**COMMON_FLOW_FIELDS},
    "upnp": {**COMMON_FLOW_FIELDS},
    "upnp_igd": {**COMMON_FLOW_FIELDS},
    "vnc": {**COMMON_FLOW_FIELDS},
    "modbus": {**COMMON_FLOW_FIELDS},
    "dnp3": {**COMMON_FLOW_FIELDS},
    "enip": {**COMMON_FLOW_FIELDS},
    # ICSNPP-ENIP writes CIP service-code detail (reads/writes/forward-opens) to cip.log,
    # separate from enip.log's session/registration records.
    "cip": {**COMMON_FLOW_FIELDS, "cip_service": "cip_service", "cip_service_code": "cip_service_code", "status": "status"},
    "bacnet_discovery": {**COMMON_FLOW_FIELDS, "source_h": "source_ip", "source_p": "source_port", "destination_h": "destination_ip", "destination_p": "destination_port"},
    "ntp": {**COMMON_FLOW_FIELDS},
    "snmp": {**COMMON_FLOW_FIELDS, "version": "version", "community": "community", "set_requests": "set_requests"},
    "files": {
        "ts": "timestamp",
        "fuid": "file_uid",
        "tx_hosts": "tx_hosts",
        "rx_hosts": "rx_hosts",
        "conn_uids": "connection_uids",
        "source": "source",
        "mime_type": "mime_type",
        "filename": "filename",
        "seen_bytes": "seen_bytes",
        "total_bytes": "total_bytes",
    },
}


LOG_NAMES = ("conn", "dns", "http", "quic", "socks", "ftp", "tftp", "smtp", "telnet", "login", "ssl", "x509", "ssh", "kerberos", "ntlm", "ldap", "ldap_bind", "ldap_search", "smb", "smb_mapping", "smb_files", "smb_cmd", "dce_rpc", "rdp", "ssdp", "upnp", "upnp_igd", "vnc", "modbus", "dnp3", "enip", "cip", "bacnet", "bacnet_discovery", "s7comm", "mms", "iec61850", "dhcp", "ntp", "snmp", "arp", "files", "weird")


def load_zeek_directory(path: str | Path) -> AnalysisContext:
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(root)

    parsed: dict[str, RowStore] = {}
    diagnostics: dict[str, dict[str, Any]] = {}
    for log_name in LOG_NAMES:
        log_path = _find_log(root, log_name)
        if not log_path:
            parsed[log_name] = RowStore()
            continue
        store = RowStore()
        diagnostic = _base_diagnostic(log_path)
        try:
            # Rows go straight from the file into the store, so a large log never exists in memory as a whole.
            for row in _iter_zeek_rows(log_path, log_name, diagnostic):
                store.append(row)
            diagnostic["rows"] = len(store)
        except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            store.close()
            store = RowStore()
            diagnostic = {
                "path": str(log_path),
                "format": _log_format(log_path),
                "rows": 0,
                "skipped_rows": 0,
                "short_rows": 0,
                "extra_value_rows": 0,
                "parse_error": f"{type(exc).__name__}: {exc}",
            }
        parsed[log_name] = store.seal()
        diagnostics[log_name] = diagnostic

    metadata = _load_metadata(root)
    metadata["zeek_parse_diagnostics"] = diagnostics
    metadata["zeek_parse_warning_count"] = sum(
        int(item.get("skipped_rows", 0))
        + int(item.get("short_rows", 0))
        + int(item.get("extra_value_rows", 0))
        + (1 if item.get("parse_error") else 0)
        for item in diagnostics.values()
    )

    return AnalysisContext(
        connections=parsed["conn"],
        dns=parsed["dns"],
        http=parsed["http"],
        quic=parsed["quic"],
        socks=parsed["socks"],
        ftp=parsed["ftp"],
        tftp=parsed["tftp"],
        smtp=parsed["smtp"],
        telnet=parsed["telnet"],
        login=parsed["login"],
        ssl=parsed["ssl"],
        x509=parsed["x509"],
        ssh=parsed["ssh"],
        kerberos=parsed["kerberos"],
        ntlm=parsed["ntlm"],
        ldap=parsed["ldap"],
        ldap_bind=parsed["ldap_bind"],
        ldap_search=parsed["ldap_search"],
        smb=parsed["smb"],
        smb_mapping=parsed["smb_mapping"],
        smb_files=parsed["smb_files"],
        smb_cmd=parsed["smb_cmd"],
        dce_rpc=parsed["dce_rpc"],
        rdp=parsed["rdp"],
        ssdp=parsed["ssdp"],
        upnp=parsed["upnp"],
        upnp_igd=parsed["upnp_igd"],
        vnc=parsed["vnc"],
        modbus=parsed["modbus"],
        dnp3=parsed["dnp3"],
        enip=parsed["enip"],
        cip=parsed["cip"],
        bacnet=parsed["bacnet"],
        bacnet_discovery=parsed["bacnet_discovery"],
        s7comm=parsed["s7comm"],
        mms=parsed["mms"],
        iec61850=parsed["iec61850"],
        dhcp=parsed["dhcp"],
        ntp=parsed["ntp"],
        snmp=parsed["snmp"],
        arp=parsed["arp"],
        files=parsed["files"],
        weird=parsed["weird"],
        metadata=metadata,
    )


def parse_zeek_log(path: str | Path, log_name: str | None = None) -> list[dict[str, Any]]:
    rows, _diagnostic = _parse_zeek_log_with_diagnostics(Path(path), log_name)
    return rows


def _parse_zeek_log_with_diagnostics(
    path: Path, log_name: str | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    diagnostic = _base_diagnostic(path)
    normalized = list(_iter_zeek_rows(path, log_name or path.stem.split(".")[0], diagnostic))
    diagnostic["rows"] = len(normalized)
    return normalized, diagnostic


def _iter_zeek_rows(path: Path, log_name: str, diagnostic: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield normalized rows one at a time. ``diagnostic`` is filled in as the file is read."""
    if path.suffix == ".json" or path.name.endswith(".log.json"):
        rows = _iter_json_lines(path, diagnostic)
    else:
        rows = _iter_ascii_log(path, diagnostic)
    for row in rows:
        yield _normalize_row(row, log_name)


def _find_log(root: Path, name: str) -> Path | None:
    candidates = [
        root / f"{name}.log",
        root / f"{name}.json",
        root / f"{name}.log.json",
    ]
    # A symlink (for example planted by a compromised Zeek container in the shared output directory) would
    # make the parser read an arbitrary host file into the report, so only regular files are accepted.
    return next((candidate for candidate in candidates if candidate.is_file() and not candidate.is_symlink()), None)


def _log_format(path: Path) -> str:
    return "json-lines" if path.suffix == ".json" or path.name.endswith(".log.json") else "ascii"


def _base_diagnostic(path: Path) -> dict[str, Any]:
    return {
        "path": str(path),
        "format": _log_format(path),
        "rows": 0,
        "skipped_rows": 0,
        "short_rows": 0,
        "extra_value_rows": 0,
        "parse_error": None,
    }


def _iter_json_lines(path: Path, diagnostic: dict[str, Any]) -> Iterator[dict[str, Any]]:
    malformed_lines: list[int] = []
    non_object_lines: list[int] = []
    shared = _ValueCache()
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                diagnostic["skipped_rows"] += 1
                if len(malformed_lines) < 10:
                    malformed_lines.append(line_number)
                continue
            if not isinstance(value, dict):
                diagnostic["skipped_rows"] += 1
                if len(non_object_lines) < 10:
                    non_object_lines.append(line_number)
                continue
            yield {key: shared(item) for key, item in value.items()}
    if malformed_lines:
        diagnostic["malformed_json_lines"] = malformed_lines
    if non_object_lines:
        diagnostic["non_object_json_lines"] = non_object_lines


def _iter_ascii_log(path: Path, diagnostic: dict[str, Any]) -> Iterator[dict[str, Any]]:
    separator = "\t"
    fields: list[str] | None = None
    unset = "-"
    empty = "(empty)"
    shared = _ValueCache()

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, raw in enumerate(handle, start=1):
            line = raw.rstrip("\r\n")
            if line.startswith("#separator "):
                token = line.split(" ", 1)[1]
                if token.startswith("\\x"):
                    try:
                        separator = bytes.fromhex(token[2:]).decode("latin1")
                    except ValueError as exc:
                        raise ValueError(f"Zeek ASCII log {path} has invalid #separator at line {line_number}") from exc
                continue
            if line.startswith("#unset_field "):
                unset = line.split(" ", 1)[1]
                continue
            if line.startswith("#empty_field "):
                empty = line.split(" ", 1)[1]
                continue
            if line.startswith("#fields"):
                parts = line.split(separator)
                fields = parts[1:] if len(parts) > 1 else line.split()[1:]
                if not fields:
                    raise ValueError(f"Zeek ASCII log {path} has an empty #fields header")
                continue
            if not line or line.startswith("#"):
                continue
            if fields is None:
                raise ValueError(f"Zeek ASCII log {path} is missing a #fields header")
            values = line.split(separator)
            if len(values) < len(fields):
                diagnostic["short_rows"] += 1
            elif len(values) > len(fields):
                diagnostic["extra_value_rows"] += 1
            row = {}
            for key, value in zip(fields, values, strict=False):
                row[key] = None if value == unset else "" if value == empty else shared(_coerce(value))
            yield row


# Fields that describe one side of a connection, as (originator, responder) pairs, under both the normalized
# names and Zeek's own. Swapping a connection's direction swaps every pair.
_DIRECTIONAL_FIELDS = (
    ("source_ip", "destination_ip"),
    ("source_port", "destination_port"),
    ("source_bytes", "destination_bytes"),
    ("source_packets", "destination_packets"),
    ("id.orig_h", "id.resp_h"),
    ("id.orig_p", "id.resp_p"),
    ("orig_bytes", "resp_bytes"),
    ("orig_pkts", "resp_pkts"),
    ("orig_ip_bytes", "resp_ip_bytes"),
    ("local_orig", "local_resp"),
    ("orig_l2_addr", "resp_l2_addr"),
)
# Zeek history letters for a TCP handshake packet: S/s = SYN, H/h = SYN-ACK (upper case = originator).
_HANDSHAKE_FLAGS = frozenset("SsHh")
# Where the IANA dynamic (ephemeral) port range starts. Linux clients start lower (32768), but many real server ports
# sit above that (EtherNet/IP 44818, BACnet 47808, PROFINET 34962-34964), so only this range is treated as "client
# ports" on its own.
EPHEMERAL_PORT_FLOOR = 49152
# Ports whose owner is the server, used to decide direction when there is no handshake. Includes industrial protocols,
# several of which are numerically in the ephemeral range.
KNOWN_SERVER_PORTS = frozenset({
    20, 21, 22, 23, 25, 53, 80, 110, 123, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 636, 873, 993, 995,
    1433, 1521, 1723, 2049, 3306, 3389, 5432, 5900, 8000, 8080, 8443,
    102, 502, 789, 1089, 1090, 1091, 1217, 1911, 1962, 2404, 2455, 4000, 4840, 4843, 4911, 5094, 9600,
    18245, 18246, 20000, 20547, 34962, 34963, 34964, 44818, 47808,
})


def _port_number(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _originator_is_server(source_port: int, destination_port: int) -> bool:
    """True when the ports show that the recorded originator is really the server (so the record is backwards)."""
    source_known = source_port in KNOWN_SERVER_PORTS
    destination_known = destination_port in KNOWN_SERVER_PORTS
    if source_known != destination_known:
        # Exactly one side is a well-known server port: that side is the server. This also protects connections that
        # are already right, such as a client to EtherNet/IP 44818, whose server port is numerically "ephemeral".
        return source_known
    if source_known:
        return False  # both are service ports: nothing says which is which
    return source_port < EPHEMERAL_PORT_FLOOR <= destination_port


def _correct_midstream_direction(row: dict[str, Any]) -> dict[str, Any]:
    """Turn around TCP connections that Zeek recorded backwards because the capture began mid-connection.

    Zeek calls the sender of the first packet it sees the originator. With no handshake in the capture that is often
    the server, so the server becomes the "originator" and the client's ephemeral port becomes the "destination
    port". Every detector and count that treats the destination port as a service then reports one bogus service per
    client port (a single PLC conversation produced about 2,500 of them, and a port scan from the PLC to its own client).

    Turned around only with strong evidence: TCP, a history made only of letters with no handshake packet and no
    flip already applied by Zeek ('^'), and ports that say which side is the server (see ``_originator_is_server``).
    Marked with ``orientation_corrected`` so reports can say so.
    """
    if str(row.get("protocol") or row.get("proto") or "").lower() != "tcp":
        return row
    history = row.get("history")
    if not isinstance(history, str) or not history.isalpha() or _HANDSHAKE_FLAGS & set(history):
        return row
    source_port, destination_port = _port_number(row.get("source_port")), _port_number(row.get("destination_port"))
    if source_port is None or destination_port is None or not _originator_is_server(source_port, destination_port):
        return row
    missing = object()
    original = dict(row)  # every swap reads from this untouched copy
    for first, second in _DIRECTIONAL_FIELDS:
        first_value, second_value = original.get(first, missing), original.get(second, missing)
        if first_value is missing and second_value is missing:
            continue
        for key, value in ((first, second_value), (second, first_value)):
            if value is missing:
                row.pop(key, None)
            else:
                row[key] = value
    row["history"] = history.swapcase()
    row["orientation_corrected"] = True
    return row


def _normalize_row(row: dict[str, Any], log_name: str) -> dict[str, Any]:
    mapping = NORMALIZERS.get(log_name, {})
    normalized = dict(row)
    if log_name == "bacnet_discovery":
        normalized["_zeek_log"] = "bacnet_discovery.log"
    for source, destination in mapping.items():
        if source in row:
            normalized[destination] = row[source]
    if log_name == "conn":
        normalized = _correct_midstream_direction(normalized)
    return normalized


class _ValueCache:
    """Gives repeated short text values (addresses, service names, states) one shared object.

    Most of a log is the same few hundred strings over and over; sharing them shrinks the rows in memory, and the
    row store writes a shared value to disk once per chunk instead of once per row. Long and unique values (such as
    connection ids) are passed through untouched.
    """

    MAX_LENGTH = 48
    MAX_ENTRIES = 50_000

    def __init__(self) -> None:
        self._seen: dict[str, str] = {}

    def __call__(self, value: Any) -> Any:
        if type(value) is not str or len(value) > self.MAX_LENGTH:
            return value
        seen = self._seen
        shared = seen.get(value)
        if shared is not None:
            return shared
        if len(seen) >= self.MAX_ENTRIES:
            seen.clear()
        seen[value] = value
        return value


def _coerce(value: str) -> Any:
    try:
        if value and all(char not in value for char in ".eE"):
            return int(value)
        return float(value)
    except ValueError:
        return value
def _load_metadata(root: Path) -> dict[str, Any]:
    metadata: dict[str, Any] = {"source": str(root)}
    for filename in ("segments.json", "network_segments.json", "subnets.json"):
        path = root / filename
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, list):
            metadata["segments"] = payload
        elif isinstance(payload, dict):
            if isinstance(payload.get("segments"), list):
                metadata["segments"] = payload["segments"]
            if isinstance(payload.get("control_system_subnets"), list):
                metadata["control_system_subnets"] = payload["control_system_subnets"]
            if isinstance(payload.get("non_control_subnets"), list):
                metadata["non_control_subnets"] = payload["non_control_subnets"]
            if isinstance(payload.get("purdue_policy"), dict):
                metadata["purdue_policy"] = payload["purdue_policy"]
            if isinstance(payload.get("outbound_volume_policy"), dict):
                metadata["outbound_volume_policy"] = payload["outbound_volume_policy"]
            elif isinstance(payload.get("data_volume_policy"), dict):
                metadata["outbound_volume_policy"] = payload["data_volume_policy"]
            if isinstance(payload.get("name_resolution_poisoning_policy"), dict):
                metadata["name_resolution_poisoning_policy"] = payload["name_resolution_poisoning_policy"]
            if isinstance(payload.get("proxy_behavior_policy"), dict):
                metadata["proxy_behavior_policy"] = payload["proxy_behavior_policy"]
            if isinstance(payload.get("ja3_outlier_policy"), dict):
                metadata["ja3_outlier_policy"] = payload["ja3_outlier_policy"]
            elif isinstance(payload.get("tls_fingerprint_policy"), dict):
                metadata["ja3_outlier_policy"] = payload["tls_fingerprint_policy"]
            if isinstance(payload.get("http_user_agent_policy"), dict):
                metadata["http_user_agent_policy"] = payload["http_user_agent_policy"]
            if isinstance(payload.get("quic_ot_policy"), dict):
                metadata["quic_ot_policy"] = payload["quic_ot_policy"]
            if isinstance(payload.get("ics_write_policy"), dict):
                metadata["ics_write_policy"] = payload["ics_write_policy"]
            if isinstance(payload.get("ntp_ot_policy"), dict):
                metadata["ntp_ot_policy"] = payload["ntp_ot_policy"]
            elif isinstance(payload.get("ntp_policy"), dict):
                metadata["ntp_ot_policy"] = payload["ntp_policy"]
            if isinstance(payload.get("dhcp_ot_policy"), dict):
                metadata["dhcp_ot_policy"] = payload["dhcp_ot_policy"]
            elif isinstance(payload.get("rogue_dhcp_policy"), dict):
                metadata["dhcp_ot_policy"] = payload["rogue_dhcp_policy"]
            if isinstance(payload.get("vlan_policy"), dict):
                metadata["vlan_policy"] = payload["vlan_policy"]
            elif isinstance(payload.get("vlan_tag_policy"), dict):
                metadata["vlan_policy"] = payload["vlan_tag_policy"]
            if isinstance(payload.get("http_upload_policy"), dict):
                metadata["http_upload_policy"] = payload["http_upload_policy"]
            elif isinstance(payload.get("large_http_upload_policy"), dict):
                metadata["http_upload_policy"] = payload["large_http_upload_policy"]
            if isinstance(payload.get("engineering_cleartext_policy"), dict):
                metadata["engineering_cleartext_policy"] = payload["engineering_cleartext_policy"]
            elif isinstance(payload.get("ftp_tftp_policy"), dict):
                metadata["engineering_cleartext_policy"] = payload["ftp_tftp_policy"]
            if isinstance(payload.get("file_transfer_policy"), dict):
                metadata["file_transfer_policy"] = payload["file_transfer_policy"]
            elif isinstance(payload.get("sensitive_file_policy"), dict):
                metadata["file_transfer_policy"] = payload["sensitive_file_policy"]
            if isinstance(payload.get("service_baseline_policy"), dict):
                metadata["service_baseline_policy"] = payload["service_baseline_policy"]
            elif isinstance(payload.get("new_service_policy"), dict):
                metadata["service_baseline_policy"] = payload["new_service_policy"]
            if isinstance(payload.get("ot_certificate_policy"), dict):
                metadata["ot_certificate_policy"] = payload["ot_certificate_policy"]
            elif isinstance(payload.get("certificate_management_policy"), dict):
                metadata["ot_certificate_policy"] = payload["certificate_management_policy"]
            if isinstance(payload.get("broadcast_multicast_ot_policy"), dict):
                metadata["broadcast_multicast_ot_policy"] = payload["broadcast_multicast_ot_policy"]
            elif isinstance(payload.get("broadcast_multicast_policy"), dict):
                metadata["broadcast_multicast_ot_policy"] = payload["broadcast_multicast_policy"]
            if isinstance(payload.get("internet_exposed_ics_policy"), dict):
                metadata["internet_exposed_ics_policy"] = payload["internet_exposed_ics_policy"]
            elif isinstance(payload.get("external_admin_ics_policy"), dict):
                metadata["internet_exposed_ics_policy"] = payload["external_admin_ics_policy"]
            if isinstance(payload.get("control_system_enterprise_policy"), dict):
                metadata["control_system_enterprise_policy"] = payload["control_system_enterprise_policy"]
            elif isinstance(payload.get("ot_enterprise_policy"), dict):
                metadata["control_system_enterprise_policy"] = payload["ot_enterprise_policy"]
            if isinstance(payload.get("ot_dns_policy"), dict):
                metadata["ot_dns_policy"] = payload["ot_dns_policy"]
            elif isinstance(payload.get("external_dns_policy"), dict):
                metadata["ot_dns_policy"] = payload["external_dns_policy"]
            elif isinstance(payload.get("dns_resolver_policy"), dict):
                metadata["ot_dns_policy"] = payload["dns_resolver_policy"]
            if isinstance(payload.get("ot_outbound_internet_policy"), dict):
                metadata["ot_outbound_internet_policy"] = payload["ot_outbound_internet_policy"]
            elif isinstance(payload.get("ot_egress_policy"), dict):
                metadata["ot_outbound_internet_policy"] = payload["ot_egress_policy"]
            elif isinstance(payload.get("outbound_internet_policy"), dict):
                metadata["ot_outbound_internet_policy"] = payload["outbound_internet_policy"]
            if isinstance(payload.get("snmp_write_policy"), dict):
                metadata["snmp_write_policy"] = payload["snmp_write_policy"]
            elif isinstance(payload.get("snmp_set_policy"), dict):
                metadata["snmp_write_policy"] = payload["snmp_set_policy"]
            if isinstance(payload.get("ot_comm_matrix_policy"), dict):
                metadata["ot_comm_matrix_policy"] = payload["ot_comm_matrix_policy"]
            elif isinstance(payload.get("communication_matrix_policy"), dict):
                metadata["ot_comm_matrix_policy"] = payload["communication_matrix_policy"]
            elif isinstance(payload.get("comm_matrix_policy"), dict):
                metadata["ot_comm_matrix_policy"] = payload["comm_matrix_policy"]
        metadata["segments_source"] = str(path)
        break

    _load_asset_inventory(root, metadata)
    return metadata


def _load_asset_inventory(root: Path, metadata: dict[str, Any]) -> None:
    for filename in ("asset_inventory.json", "assets.json", "inventory.json"):
        path = root / filename
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        assets = payload.get("assets") if isinstance(payload, dict) else payload
        if isinstance(assets, list):
            metadata["asset_inventory"] = [item for item in assets if isinstance(item, dict)]
            metadata["asset_inventory_source"] = str(path)
            return

    csv_path = root / "asset_inventory.csv"
    if csv_path.exists():
        try:
            with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
                rows = [dict(row) for row in csv.DictReader(handle)]
        except OSError:
            return
        metadata["asset_inventory"] = rows
        metadata["asset_inventory_source"] = str(csv_path)
