# Contract profile fixtures

Representative Detection Context v3 profiles used by `backend/tests/test_frontend_backend_contract.py` and `backend/tests/test_adapter_parity.py`.

Comparison rule: exact structural JSON equality; object key order ignored; list order preserved.

| File | Purpose |
| --- | --- |
| `minimal.json` | empty/default context |
| `observed_only_no_authorization.json` | Zeek observations remain facts and do not become authorization |
| `ipv4_only_policy.json` | capture-scope IPv4 policy plus Purdue/VLAN/DHCP aliases and types |
| `ipv6_allowed_and_unknown_purdue.json` | explicit IPv6 allowance and preserved Purdue dropdown value |
| `trusted_infrastructure.json` | DNS/NTP/DHCP/management policy routing and deduplication |
| `explicit_allowlists.json` | ignored hosts, segment exceptions, and external destination routing |
| `authorized_controls_all_protocols.json` | Modbus, DNP3, S7comm, and EtherNet/IP/CIP authorization shapes |
| `advanced_overrides.json` | supported override namespaces, precedence, and unsupported namespace isolation |
| `comprehensive.json` | mixed profile regression coverage |

These were previously duplicated in a `parity_profiles/` folder that differed only in each profile's `id`; that copy and its manifest were removed so there is one source of truth.
